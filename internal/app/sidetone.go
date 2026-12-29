package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	sidetoneDefaultBaseURL = "https://sidetone.page"
	sidetoneDefaultTitle   = "aruba-sign"
	sidetoneHTTPTimeout    = 15 * time.Second
	sidetoneMaxBodyBytes   = 1 << 20 // 1 MiB
	sidetoneMinExpiresSec  = 30
	sidetoneMaxExpiresSec  = 86400
)

// OOBApprovalMode selects how out-of-band push approval works for CSC
// credentials/authorize requests.
type OOBApprovalMode string

const (
	OOBModeNone     OOBApprovalMode = ""
	OOBModeApproval OOBApprovalMode = "approval" // 1-tap Approve/Deny; server generates auto-OTP only after approval
	OOBModeReply    OOBApprovalMode = "reply"    // user enters 6/8-digit Aruba OTP in the push notification reply
)

// OOBRequest describes an out-of-band user approval or OTP prompt.
type OOBRequest struct {
	CorrelationID    string
	Title            string
	Prompt           string
	URL              string // optional https:// tap destination (e.g. Passkey PRF /oob/<tx> page)
	Mode             OOBApprovalMode
	ExpiresInSeconds int
	CallbackURL      string
	CallbackToken    string
}

// OOBStartResult is returned when an OOB prompt has been dispatched.
type OOBStartResult struct {
	EventID   string
	Delivered int
}

// OOBStatusKind represents the normalized state of an OOB approval prompt.
type OOBStatusKind string

const (
	OOBStatusPending  OOBStatusKind = "pending"
	OOBStatusApproved OOBStatusKind = "approved"
	OOBStatusReplied  OOBStatusKind = "replied"
	OOBStatusDenied   OOBStatusKind = "denied"
	OOBStatusExpired  OOBStatusKind = "expired"
	OOBStatusCanceled OOBStatusKind = "canceled"
)

// OOBStatus captures the current state (and optional reply text) of an OOB prompt.
type OOBStatus struct {
	Status OOBStatusKind
	Text   string // populated only for OOBStatusReplied; never logged
}

// OOBApprover abstracts an out-of-band approval backend (such as Sidetone).
type OOBApprover interface {
	Mode() OOBApprovalMode
	SupportsWebhook() bool
	Start(ctx context.Context, req OOBRequest) (OOBStartResult, error)
	Poll(ctx context.Context, eventID string) (OOBStatus, error)
	Cancel(ctx context.Context, eventID string) error
}

// SidetoneConfig configures the pure-Go Sidetone HTTP client.
type SidetoneConfig struct {
	BaseURL   string // default https://sidetone.page
	Token     string // webhook token (whk_...) or agent token (hark_... / sidetone_...)
	Mode      OOBApprovalMode
	Title     string
	DeviceIDs []string
	HTTP      *http.Client // optional override for tests
}

// SidetoneClient talks directly to sidetone.page over net/http without any
// external binary dependency (works inside FROM scratch containers).
// It automatically selects Sidetone's Webhook API (/hooks/:token) for whk_*
// tokens and Agent API (/api/agent/interactions) for agent Bearer tokens.
type SidetoneClient struct {
	baseURL        string
	token          string
	isWebhookToken bool
	mode           OOBApprovalMode
	title          string
	deviceIDs      []string
	http           *http.Client
}

// NewSidetoneClient validates configuration and creates a SidetoneClient.
func NewSidetoneClient(cfg SidetoneConfig) (*SidetoneClient, error) {
	base := strings.TrimSpace(cfg.BaseURL)
	if base == "" {
		base = sidetoneDefaultBaseURL
	}
	normalizedBase, err := validateSidetoneBaseURL(base)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.Token)
	if len(token) < 8 || strings.ContainsAny(token, " \t\r\n/?#") {
		return nil, fail(2, "sidetone_token", "token Sidetone mancante o formato non valido")
	}
	if cfg.Mode != OOBModeApproval && cfg.Mode != OOBModeReply {
		return nil, fail(2, "sidetone_mode", "modalità Sidetone non valida: usare approval oppure reply")
	}
	title := strings.TrimSpace(cfg.Title)
	if title == "" {
		title = sidetoneDefaultTitle
	}
	if len([]rune(title)) > 80 {
		title = string([]rune(title)[:80])
	}
	var devices []string
	for _, d := range cfg.DeviceIDs {
		d = strings.TrimSpace(d)
		if d != "" {
			devices = append(devices, d)
		}
	}
	if len(devices) > 50 {
		return nil, fail(2, "sidetone_device", "al massimo 50 device ID Sidetone")
	}

	httpClient := cfg.HTTP
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: sidetoneHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				// Never follow redirects so the Sidetone token cannot be forwarded elsewhere.
				return http.ErrUseLastResponse
			},
		}
	}

	return &SidetoneClient{
		baseURL:        normalizedBase,
		token:          token,
		isWebhookToken: strings.HasPrefix(token, "whk_"),
		mode:           cfg.Mode,
		title:          title,
		deviceIDs:      devices,
		http:           httpClient,
	}, nil
}

func validateSidetoneBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fail(2, "sidetone_url", "URL Sidetone non valido: usare https://sidetone.page (senza credenziali o query)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return "", fail(2, "sidetone_url", "URL Sidetone in HTTP consentito solo su loopback (usare https://)")
		}
	default:
		return "", fail(2, "sidetone_url", "URL Sidetone non valido: usare https://")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func (c *SidetoneClient) Mode() OOBApprovalMode { return c.mode }

// SupportsWebhook reports whether the configured Sidetone token supports
// server-to-server webhook callbacks (only whk_* webhook service tokens do).
func (c *SidetoneClient) SupportsWebhook() bool { return c.isWebhookToken }

func (c *SidetoneClient) Start(ctx context.Context, req OOBRequest) (OOBStartResult, error) {
	expires := req.ExpiresInSeconds
	if expires < sidetoneMinExpiresSec {
		expires = sidetoneMinExpiresSec
	}
	if expires > sidetoneMaxExpiresSec {
		expires = sidetoneMaxExpiresSec
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = c.title
	}
	if c.isWebhookToken {
		return c.startWebhook(ctx, req, title, expires)
	}
	return c.startAgentInteraction(ctx, req, title, expires)
}

func (c *SidetoneClient) Poll(ctx context.Context, eventID string) (OOBStatus, error) {
	if strings.TrimSpace(eventID) == "" {
		return OOBStatus{}, errors.New("eventId Sidetone mancante")
	}
	if c.isWebhookToken {
		return c.pollWebhook(ctx, eventID)
	}
	return c.pollAgentInteraction(ctx, eventID)
}

// Cancel cancels a pending prompt and (for webhook tokens) withdraws the
// notification from registered devices. Best-effort and idempotent.
func (c *SidetoneClient) Cancel(ctx context.Context, eventID string) error {
	if strings.TrimSpace(eventID) == "" {
		return nil
	}
	if c.isWebhookToken {
		return c.cancelWebhook(ctx, eventID)
	}
	return c.cancelAgentInteraction(ctx, eventID)
}

// --- Sidetone Webhook API (/hooks/:token) ---

type sidetoneWebhookCallback struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

type sidetoneWebhookResponseSpec struct {
	Type             string                   `json:"type"`
	ExpiresInSeconds int                      `json:"expiresInSeconds,omitempty"`
	CorrelationID    string                   `json:"correlationId,omitempty"`
	Callback         *sidetoneWebhookCallback `json:"callback,omitempty"`
}

type sidetoneWebhookSendRequest struct {
	Title     string                       `json:"title,omitempty"`
	Body      string                       `json:"body"`
	URL       string                       `json:"url,omitempty"`
	DeviceIDs []string                     `json:"deviceIds,omitempty"`
	Response  *sidetoneWebhookResponseSpec `json:"response"`
}

type sidetoneWebhookSendResponse struct {
	OK        bool   `json:"ok"`
	EventID   string `json:"eventId"`
	Delivered int    `json:"delivered"`
	Error     string `json:"error,omitempty"`
}

type sidetoneWebhookEventState struct {
	OK    bool `json:"ok"`
	Event struct {
		ID       string `json:"id"`
		Response struct {
			Status        string  `json:"status"`
			Action        string  `json:"action"`
			Text          *string `json:"text"`
			CorrelationID string  `json:"correlationId"`
		} `json:"response"`
	} `json:"event"`
}

func (c *SidetoneClient) startWebhook(ctx context.Context, req OOBRequest, title string, expires int) (OOBStartResult, error) {
	respType := "approval"
	if req.Mode == OOBModeReply || (req.Mode == "" && c.mode == OOBModeReply) {
		respType = "text"
	}
	payload := sidetoneWebhookSendRequest{
		Title:     title,
		Body:      req.Prompt,
		URL:       req.URL,
		DeviceIDs: c.deviceIDs,
		Response: &sidetoneWebhookResponseSpec{
			Type:             respType,
			ExpiresInSeconds: expires,
			CorrelationID:    req.CorrelationID,
		},
	}
	if req.CallbackURL != "" && req.CallbackToken != "" {
		payload.Response.Callback = &sidetoneWebhookCallback{
			URL:   req.CallbackURL,
			Token: req.CallbackToken,
		}
	}

	endpoint := c.baseURL + "/hooks/" + url.PathEscape(c.token)
	var out sidetoneWebhookSendResponse
	status, err := c.doJSON(ctx, http.MethodPost, endpoint, false, req.CorrelationID, payload, &out)
	if err != nil {
		return OOBStartResult{}, err
	}
	if status < 200 || status >= 300 || !out.OK || out.EventID == "" {
		return OOBStartResult{}, fmt.Errorf("Sidetone ha rifiutato l'invio della richiesta (HTTP %d)", status)
	}
	if out.Delivered == 0 {
		// No active iOS device accepted the push; withdraw/cancel best-effort.
		_ = c.cancelWebhook(ctx, out.EventID)
		return OOBStartResult{}, errors.New("nessun dispositivo Sidetone attivo ha ricevuto la notifica")
	}
	return OOBStartResult{EventID: out.EventID, Delivered: out.Delivered}, nil
}

func (c *SidetoneClient) pollWebhook(ctx context.Context, eventID string) (OOBStatus, error) {
	endpoint := c.baseURL + "/hooks/" + url.PathEscape(c.token) + "/events/" + url.PathEscape(eventID)
	var out sidetoneWebhookEventState
	status, err := c.doJSON(ctx, http.MethodGet, endpoint, false, "", nil, &out)
	if err != nil {
		return OOBStatus{}, err
	}
	if status == http.StatusNotFound {
		return OOBStatus{Status: OOBStatusExpired}, nil
	}
	if status < 200 || status >= 300 || !out.OK {
		return OOBStatus{}, fmt.Errorf("impossibile leggere lo stato Sidetone (HTTP %d)", status)
	}
	text := ""
	if out.Event.Response.Text != nil {
		text = *out.Event.Response.Text
	}
	return mapSidetoneStatus(out.Event.Response.Status, text), nil
}

func (c *SidetoneClient) cancelWebhook(ctx context.Context, eventID string) error {
	base := c.baseURL + "/hooks/" + url.PathEscape(c.token) + "/events/" + url.PathEscape(eventID)
	var cancelErr error
	if status, err := c.doJSON(ctx, http.MethodPost, base+"/cancel", false, "", map[string]any{}, nil); err != nil {
		cancelErr = err
	} else if status >= 400 && status != http.StatusNotFound {
		cancelErr = fmt.Errorf("annullamento Sidetone fallito (HTTP %d)", status)
	}
	// Best-effort silent notification withdrawal from iPhones (idempotent).
	if status, err := c.doJSON(ctx, http.MethodPost, base+"/withdraw", false, "", map[string]any{}, nil); err != nil && cancelErr == nil {
		cancelErr = err
	} else if status >= 400 && status != http.StatusNotFound && cancelErr == nil {
		cancelErr = fmt.Errorf("ritiro notifica Sidetone fallito (HTTP %d)", status)
	}
	return cancelErr
}

// --- Sidetone Agent API (/api/agent/interactions) ---

type sidetoneAgentInteractionRequest struct {
	Title            string   `json:"title"`
	Prompt           string   `json:"prompt"`
	Kind             string   `json:"kind"`
	URL              string   `json:"url,omitempty"`
	ExpiresInSeconds int      `json:"expiresInSeconds,omitempty"`
	DeviceIDs        []string `json:"deviceIds,omitempty"`
}

type sidetoneAgentInteraction struct {
	ID       string  `json:"id"`
	Kind     string  `json:"kind"`
	Status   string  `json:"status"`
	Response *string `json:"response"`
}

type sidetoneAgentCreateResponse struct {
	Interaction sidetoneAgentInteraction `json:"interaction"`
	Accepted    int                      `json:"accepted"`
}

type sidetoneAgentGetResponse struct {
	Interaction sidetoneAgentInteraction `json:"interaction"`
}

func (c *SidetoneClient) startAgentInteraction(ctx context.Context, req OOBRequest, title string, expires int) (OOBStartResult, error) {
	if req.CallbackURL != "" {
		return OOBStartResult{}, errors.New("webhook callback supportato solo con token servizio Sidetone (whk_...)")
	}
	kind := "approval"
	if req.Mode == OOBModeReply || (req.Mode == "" && c.mode == OOBModeReply) {
		kind = "reply"
	}
	payload := sidetoneAgentInteractionRequest{
		Title:            title,
		Prompt:           req.Prompt,
		Kind:             kind,
		URL:              req.URL,
		ExpiresInSeconds: expires,
		DeviceIDs:        c.deviceIDs,
	}
	endpoint := c.baseURL + "/api/agent/interactions"
	var out sidetoneAgentCreateResponse
	status, err := c.doJSON(ctx, http.MethodPost, endpoint, true, req.CorrelationID, payload, &out)
	if err != nil {
		return OOBStartResult{}, err
	}
	if status < 200 || status >= 300 || out.Interaction.ID == "" {
		return OOBStartResult{}, fmt.Errorf("Sidetone ha rifiutato l'invio dell'interazione (HTTP %d)", status)
	}
	if out.Accepted == 0 {
		_ = c.cancelAgentInteraction(ctx, out.Interaction.ID)
		return OOBStartResult{}, errors.New("nessun dispositivo Sidetone attivo ha ricevuto la notifica")
	}
	return OOBStartResult{EventID: out.Interaction.ID, Delivered: out.Accepted}, nil
}

func (c *SidetoneClient) pollAgentInteraction(ctx context.Context, eventID string) (OOBStatus, error) {
	endpoint := c.baseURL + "/api/agent/interactions/" + url.PathEscape(eventID)
	var out sidetoneAgentGetResponse
	status, err := c.doJSON(ctx, http.MethodGet, endpoint, true, "", nil, &out)
	if err != nil {
		return OOBStatus{}, err
	}
	if status == http.StatusNotFound {
		return OOBStatus{Status: OOBStatusExpired}, nil
	}
	if status < 200 || status >= 300 || out.Interaction.ID == "" {
		return OOBStatus{}, fmt.Errorf("impossibile leggere lo stato interazione Sidetone (HTTP %d)", status)
	}
	text := ""
	if out.Interaction.Response != nil {
		text = *out.Interaction.Response
	}
	return mapSidetoneStatus(out.Interaction.Status, text), nil
}

func (c *SidetoneClient) cancelAgentInteraction(ctx context.Context, eventID string) error {
	endpoint := c.baseURL + "/api/agent/interactions/" + url.PathEscape(eventID) + "/cancel"
	status, err := c.doJSON(ctx, http.MethodPost, endpoint, true, "", map[string]any{}, nil)
	if err != nil {
		return err
	}
	if status >= 400 && status != http.StatusNotFound {
		return fmt.Errorf("annullamento interazione Sidetone fallito (HTTP %d)", status)
	}
	return nil
}

// doJSON performs an HTTP request to Sidetone and strictly sanitizes transport
// errors so that webhook URLs containing whk_* tokens can never leak into logs
// or error responses.
func (c *SidetoneClient) doJSON(ctx context.Context, method, endpoint string, useBearer bool, idempotencyKey string, bodyPayload any, respOut any) (int, error) {
	var bodyReader io.Reader
	if bodyPayload != nil {
		raw, err := json.Marshal(bodyPayload)
		if err != nil {
			return 0, errors.New("impossibile serializzare la richiesta Sidetone")
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, errors.New("richiesta HTTP Sidetone non valida")
	}
	req.Header.Set("Accept", "application/json")
	if bodyPayload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if useBearer {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// Never return raw url.Error (it includes the full URL with /hooks/whk_...).
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return 0, errors.New("timeout o interruzione nella comunicazione con Sidetone")
		}
		return 0, errors.New("errore di connessione al servizio Sidetone")
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, sidetoneMaxBodyBytes+1))
	if err != nil || len(rawResp) > sidetoneMaxBodyBytes {
		return resp.StatusCode, errors.New("risposta Sidetone illeggibile o troppo grande")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, errors.New("Sidetone ha restituito un redirect non consentito")
	}
	if respOut != nil && len(bytes.TrimSpace(rawResp)) > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return resp.StatusCode, errors.New("risposta JSON Sidetone non valida")
		}
	}
	return resp.StatusCode, nil
}

// mapSidetoneStatus normalizes Sidetone webhook/interaction states into
// OOBStatus. Any unknown terminal state fails closed as OOBStatusDenied.
func mapSidetoneStatus(status, text string) OOBStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending":
		return OOBStatus{Status: OOBStatusPending}
	case "approved", "yes":
		return OOBStatus{Status: OOBStatusApproved}
	case "replied":
		return OOBStatus{Status: OOBStatusReplied, Text: text}
	case "expired":
		return OOBStatus{Status: OOBStatusExpired}
	case "canceled", "cancelled":
		return OOBStatus{Status: OOBStatusCanceled}
	default:
		// denied, no, dismissed, more_context, or any unknown state -> fail closed.
		return OOBStatus{Status: OOBStatusDenied}
	}
}

// sidetoneCallbackPayload matches Sidetone's POST notification.response webhook.
type sidetoneCallbackPayload struct {
	Type          string  `json:"type"`
	EventID       string  `json:"eventId"`
	CorrelationID string  `json:"correlationId"`
	Kind          string  `json:"kind"`
	Status        string  `json:"status"`
	Action        string  `json:"action"`
	Text          *string `json:"text"`
	RespondedAt   string  `json:"respondedAt"`
}

func (p sidetoneCallbackPayload) toOOBStatus() OOBStatus {
	text := ""
	if p.Text != nil {
		text = *p.Text
	}
	return mapSidetoneStatus(p.Status, text)
}
