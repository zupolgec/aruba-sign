package app

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CSCServerConfig controls the local/self-hosted CSC API v2 bridge server.
type CSCServerConfig struct {
	BaseURL               string
	Token                 string
	OAuthClientID         string
	OnlyProfile           string             // when set, expose only this profile
	InlineProfiles        map[string]Profile // optional headless in-memory profiles (no profiles.json needed)
	StateDir              string             // optional writable state directory for locks & .otp-used
	OTPMode               string             // "any" (default), "auto", or "explicit"
	SADTTL                time.Duration
	CertCacheTTL          time.Duration
	Approver              OOBApprover   // optional OOB approval backend (e.g. Sidetone)
	ApprovalTimeout       time.Duration // default 180s (30s..10m)
	ApprovalPollInterval  time.Duration // default 1s
	WebhookCallbackSecret string        // optional Bearer secret for POST /csc/v2/oob/sidetone/callback
	WebhookCallbackURL    string        // optional explicit callback URL (defaults to BaseURL + cscOOBCallbackPath)
	Now                   func() time.Time
	LogErr                func(string) // sanitized operational warnings (never secrets)
}

// CSCServer implements the Cloud Signature Consortium (CSC) API v2.0.0.0
// bridge backed by Aruba ARSS SignHash, with optional OOB push approval.
type CSCServer struct {
	cli       *CLI
	cfg       CSCServerConfig
	tokens    *authTokenStore
	sads      *sadStore
	handles   *authHandleStore
	certCache *CertCache
	mux       *http.ServeMux
	now       func() time.Time

	signMu       sync.Mutex
	profileLocks map[string]*sync.Mutex
	lastOTPs     map[string]string
}

// NewCSCServer creates a CSC API v2 server reusing CLI's config, vault, OTP
// window protection, SOAP client factory, and revocation/AIA fetcher.
func NewCSCServer(cli *CLI, cfg CSCServerConfig) (*CSCServer, error) {
	if cfg.Token == "" {
		return nil, fail(2, "token", "il server CSC richiede un token di autenticazione")
	}
	if cfg.OTPMode == "" {
		cfg.OTPMode = "any"
	}
	if cfg.OTPMode != "any" && cfg.OTPMode != "auto" && cfg.OTPMode != "explicit" {
		return nil, fail(2, "otp_mode", "valore non valido per --otp-mode: usare any, auto oppure explicit")
	}
	if cfg.SADTTL == 0 {
		cfg.SADTTL = cscDefaultSADTTL
	}
	if cfg.SADTTL < cscMinSADTTL || cfg.SADTTL > cscMaxSADTTL {
		return nil, fail(2, "sad_ttl", "valore non valido per --sad-ttl: consentito tra 10s e 5m")
	}
	if cfg.OAuthClientID == "" {
		cfg.OAuthClientID = cscDefaultOAuthClientID
	}
	if cfg.ApprovalTimeout == 0 {
		cfg.ApprovalTimeout = cscDefaultApprovalTimeout
	}
	if cfg.Approver != nil {
		if cfg.ApprovalTimeout < cscMinApprovalTimeout || cfg.ApprovalTimeout > cscMaxApprovalTimeout {
			return nil, fail(2, "approval_timeout", "valore non valido per --approval-timeout: consentito tra 30s e 10m")
		}
		if cfg.Approver.Mode() == OOBModeApproval && cfg.OTPMode == "explicit" {
			return nil, fail(2, "otp_mode", "--sidetone-mode approval usa auto-OTP lato server e non è compatibile con --otp-mode explicit")
		}
		if cfg.Approver.Mode() == OOBModeReply && cfg.OTPMode == "auto" {
			return nil, fail(2, "otp_mode", "--sidetone-mode reply riceve l'OTP dall'utente e non è compatibile con --otp-mode auto")
		}
		if cfg.WebhookCallbackSecret != "" {
			if len(cfg.WebhookCallbackSecret) < 16 || len(cfg.WebhookCallbackSecret) > 512 {
				return nil, fail(2, "sidetone_callback_secret", "il segreto webhook Sidetone deve avere tra 16 e 512 caratteri")
			}
			if !cfg.Approver.SupportsWebhook() {
				return nil, fail(2, "sidetone_webhook", "il callback webhook richiede un token servizio Sidetone (whk_...); usare polling con token agente")
			}
		}
	}
	if cfg.ApprovalPollInterval == 0 {
		cfg.ApprovalPollInterval = cscDefaultApprovalPollInterval
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	s := &CSCServer{
		cli:          cli,
		cfg:          cfg,
		tokens:       newAuthTokenStore(cfg.Token, cfg.OAuthClientID, now),
		sads:         newSADStore(now),
		handles:      newAuthHandleStore(now),
		certCache:    NewCertCache(cfg.CertCacheTTL),
		now:          now,
		profileLocks: map[string]*sync.Mutex{},
		lastOTPs:     map[string]string{},
	}
	s.certCache.now = now

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/oauth2/token", s.handleOAuthToken)
	mux.HandleFunc("/csc/v2/info", s.handleInfo)
	mux.HandleFunc("/csc/v2/credentials/list", s.requireBearer(s.handleCredentialsList))
	mux.HandleFunc("/csc/v2/credentials/info", s.requireBearer(s.handleCredentialsInfo))
	mux.HandleFunc("/csc/v2/credentials/authorize", s.requireBearer(s.handleCredentialsAuthorize))
	mux.HandleFunc("/csc/v2/credentials/authorizeCheck", s.requireBearer(s.handleCredentialsAuthorizeCheck))
	mux.HandleFunc("/csc/v2/signatures/signHash", s.requireBearer(s.handleSignHash))
	if cfg.Approver != nil && cfg.WebhookCallbackSecret != "" {
		mux.HandleFunc(cscOOBCallbackPath, s.handleSidetoneCallback)
	}
	s.mux = mux
	return s, nil
}

// StartSweeper periodically cleans up expired OOB handles and withdraws their
// Sidetone notifications, cancelling any remaining pending prompts on ctx.Done().
func (s *CSCServer) StartSweeper(ctx context.Context) {
	if s.cfg.Approver == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.SweepExpired(ctx)
			case <-ctx.Done():
				s.CancelAllPending()
				return
			}
		}
	}()
}

// SweepExpired cancels/withdraws notifications for handles whose expiry passed.
func (s *CSCServer) SweepExpired(ctx context.Context) {
	if s.cfg.Approver == nil {
		return
	}
	for _, eventID := range s.handles.sweepExpired() {
		s.cancelOOBBestEffort(ctx, eventID)
	}
}

// CancelAllPending withdraws all still-pending OOB prompts (used on shutdown).
func (s *CSCServer) CancelAllPending() {
	if s.cfg.Approver == nil {
		return
	}
	ids := s.handles.cancelAllPending()
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, eventID := range ids {
		s.cancelOOBBestEffort(ctx, eventID)
	}
}

func (s *CSCServer) cancelOOBBestEffort(ctx context.Context, eventID string) {
	if s.cfg.Approver == nil || eventID == "" {
		return
	}
	cancelCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.cfg.Approver.Cancel(cancelCtx, eventID); err != nil && s.cfg.LogErr != nil {
		s.cfg.LogErr("impossibile ritirare la notifica Sidetone: " + err.Error())
	}
}

func (s *CSCServer) cancelOOBAsync(eventID string) {
	if s.cfg.Approver == nil || eventID == "" {
		return
	}
	go s.cancelOOBBestEffort(context.Background(), eventID)
}

func (s *CSCServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte("ok\n"))
	}
}

// SetBaseURL updates the advertised base URL once the listener address is bound
// (for example when --listen 127.0.0.1:0 picks an ephemeral port).
func (s *CSCServer) SetBaseURL(u string) {
	s.cfg.BaseURL = strings.TrimRight(u, "/")
}

func (s *CSCServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// ExposedProfiles returns the sorted list of signing profile names exposed as
// CSC credentials. TSA-only and store=none profiles are excluded.
func (s *CSCServer) ExposedProfiles() ([]string, map[string]Profile, error) {
	var all map[string]Profile
	if len(s.cfg.InlineProfiles) > 0 {
		all = s.cfg.InlineProfiles
	} else {
		_, cfg, err := s.cli.config()
		if err != nil {
			return nil, nil, err
		}
		all = cfg.Profiles
	}
	if s.cfg.OnlyProfile != "" {
		p, ok := all[s.cfg.OnlyProfile]
		if !ok {
			return nil, nil, fail(2, "profile", "profilo non configurato: "+s.cfg.OnlyProfile)
		}
		if p.Store == "none" {
			return nil, nil, fail(2, "profile", "il profilo selezionato non contiene credenziali di firma (store=none)")
		}
		return []string{s.cfg.OnlyProfile}, map[string]Profile{s.cfg.OnlyProfile: p}, nil
	}
	profiles := map[string]Profile{}
	var names []string
	for name, p := range all {
		if p.Store == "none" {
			continue
		}
		profiles[name] = p
		names = append(names, name)
	}
	slices.Sort(names)
	return names, profiles, nil
}

// Prefetch warms the public certificate cache for every exposed profile without
// generating any OTP.
func (s *CSCServer) Prefetch(ctx context.Context) error {
	names, profiles, err := s.ExposedProfiles()
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := s.getCertificate(ctx, name, profiles[name]); err != nil {
			return err
		}
	}
	return nil
}

func (s *CSCServer) profileMutex(name string) *sync.Mutex {
	s.signMu.Lock()
	defer s.signMu.Unlock()
	m, ok := s.profileLocks[name]
	if !ok {
		m = &sync.Mutex{}
		s.profileLocks[name] = m
	}
	return m
}

func (s *CSCServer) requireMethodPost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCSCError(w, http.StatusMethodNotAllowed, "invalid_request", "metodo HTTP non consentito: usare POST")
		return false
	}
	return true
}

func (s *CSCServer) requireBearer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.requireMethodPost(w, r) {
			return
		}
		auth := r.Header.Get("Authorization")
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !s.tokens.validateBearer(strings.TrimSpace(parts[1])) {
			writeCSCError(w, http.StatusUnauthorized, "invalid_token", "token Bearer mancante o non valido")
			return
		}
		next(w, r)
	}
}

func (s *CSCServer) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if !s.requireMethodPost(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, cscMaxBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "corpo form OAuth2 non valido")
		return
	}
	grantType := r.PostForm.Get("grant_type")
	if grantType == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro grant_type obbligatorio")
		return
	}
	if grantType != "client_credentials" {
		writeCSCError(w, http.StatusBadRequest, "unsupported_grant_type", "solo grant_type=client_credentials è supportato")
		return
	}
	clientID, clientSecret, hasBasic := r.BasicAuth()
	if hasBasic {
		// RFC 6749 §2.3.1: Basic credentials may be application/x-www-form-urlencoded.
		if decoded, err := url.QueryUnescape(clientID); err == nil {
			clientID = decoded
		}
		if decoded, err := url.QueryUnescape(clientSecret); err == nil {
			clientSecret = decoded
		}
	} else {
		clientID = r.PostForm.Get("client_id")
		clientSecret = r.PostForm.Get("client_secret")
	}
	if !s.tokens.validateClient(clientID, clientSecret) {
		w.Header().Set("WWW-Authenticate", `Basic realm="aruba-sign-csc"`)
		writeCSCError(w, http.StatusUnauthorized, "invalid_client", "credenziali client OAuth2 non valide")
		return
	}
	tok, expiresIn, err := s.tokens.issueOAuthToken(cscOAuthTokenTTL)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile emettere il token OAuth2")
		return
	}
	writeCSCJSON(w, http.StatusOK, cscOAuthTokenResponse{
		AccessToken: tok,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		Scope:       "service",
	})
}

func (s *CSCServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	if !s.requireMethodPost(w, r) {
		return
	}
	var req cscInfoRequest
	if err := decodeCSCJSON(w, r, true, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	lang := "it-IT"
	if strings.HasPrefix(strings.ToLower(req.Lang), "en") {
		lang = "en-US"
	}
	methods := []string{
		"info",
		"credentials/list",
		"credentials/info",
		"credentials/authorize",
	}
	if s.cfg.Approver != nil {
		methods = append(methods, "credentials/authorizeCheck")
	}
	methods = append(methods, "signatures/signHash")
	resp := cscInfoResponse{
		Specs:                     cscSpecVersion,
		Name:                      "aruba-sign",
		Region:                    "IT",
		Lang:                      lang,
		Description:               "CSC API v2 bridge backed by Aruba ARSS remote signing",
		AuthType:                  []string{"oauth2client", "external"},
		OAuth2:                    s.cfg.BaseURL,
		AsynchronousOperationMode: false,
		Methods:                   methods,
		SignAlgorithms: cscSignAlgorithms{
			Algos: []string{
				oidSHA256WithRSA,
				oidRSAEncryption,
				oidECDSAWithSHA256,
			},
		},
	}
	writeCSCJSON(w, http.StatusOK, resp)
}

func (s *CSCServer) handleCredentialsList(w http.ResponseWriter, r *http.Request) {
	var req cscCredentialsListRequest
	if err := decodeCSCJSON(w, r, true, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	certsMode := req.Certificates
	if certsMode == "" {
		certsMode = "none"
	}
	if certsMode != "none" && certsMode != "single" && certsMode != "chain" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "valore non valido per certificates: usare none, single o chain")
		return
	}
	if req.MaxResults < 0 {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "maxResults non può essere negativo")
		return
	}
	names, profiles, err := s.ExposedProfiles()
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}

	var filteredIDs []string
	var filteredInfos []cscCredentialInfoResponse
	for _, name := range names {
		if !req.CredentialInfo && !req.OnlyValid {
			filteredIDs = append(filteredIDs, name)
			continue
		}
		cached, err := s.getCertificate(r.Context(), name, profiles[name])
		if err != nil {
			s.writeUpstreamError(w, err)
			return
		}
		info := s.buildCredentialInfo(name, cached, certsMode, req.CertInfo, req.AuthInfo, req.Lang)
		if req.OnlyValid && info.Cert.Status != "valid" {
			continue
		}
		filteredIDs = append(filteredIDs, name)
		if req.CredentialInfo {
			info.CredentialID = name
			filteredInfos = append(filteredInfos, info)
		}
	}

	start := 0
	if req.PageToken != "" {
		n, err := strconv.Atoi(req.PageToken)
		if err != nil || n < 0 || n > len(filteredIDs) {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "pageToken non valido")
			return
		}
		start = n
	}
	end := len(filteredIDs)
	nextToken := ""
	if req.MaxResults > 0 && start+req.MaxResults < end {
		end = start + req.MaxResults
		nextToken = strconv.Itoa(end)
	}

	resp := cscCredentialsListResponse{
		CredentialIDs: filteredIDs[start:end],
		NextPageToken: nextToken,
		OnlyValid:     req.OnlyValid,
	}
	if resp.CredentialIDs == nil {
		resp.CredentialIDs = []string{}
	}
	if req.CredentialInfo {
		resp.CredentialInfos = filteredInfos[start:end]
		if resp.CredentialInfos == nil {
			resp.CredentialInfos = []cscCredentialInfoResponse{}
		}
	}
	writeCSCJSON(w, http.StatusOK, resp)
}

func (s *CSCServer) handleCredentialsInfo(w http.ResponseWriter, r *http.Request) {
	var req cscCredentialsInfoRequest
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.CredentialID == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro credentialID obbligatorio")
		return
	}
	certsMode := req.Certificates
	if certsMode == "" {
		certsMode = "single"
	}
	if certsMode != "none" && certsMode != "single" && certsMode != "chain" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "valore non valido per certificates: usare none, single o chain")
		return
	}
	profile, ok, err := s.lookupProfile(req.CredentialID)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}
	if !ok {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "credentialID sconosciuto o non esposto")
		return
	}
	cached, err := s.getCertificate(r.Context(), req.CredentialID, profile)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	resp := s.buildCredentialInfo(req.CredentialID, cached, certsMode, req.CertInfo, req.AuthInfo, req.Lang)
	writeCSCJSON(w, http.StatusOK, resp)
}

func (s *CSCServer) handleCredentialsAuthorize(w http.ResponseWriter, r *http.Request) {
	var req cscAuthorizeRequest
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.CredentialID == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro credentialID obbligatorio")
		return
	}
	profile, ok, err := s.lookupProfile(req.CredentialID)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}
	if !ok {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "credentialID sconosciuto o non esposto")
		return
	}
	hashes, err := normalizeCSCHashes(req.Hashes, req.Hash)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.NumSignatures < 1 || req.NumSignatures != len(hashes) {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "numSignatures deve corrispondere esattamente al numero di hash (SCAL2)")
		return
	}
	hashAlgoOID, err := normalizeCSCHashAlgo(req.HashAlgorithmOID, req.HashAlgo)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	otp, err := extractCSCOTP(req.AuthData, req.OTP)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	if s.cfg.Approver != nil {
		if otp != "" {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "OTP in-band non ammesso quando l'approvazione OOB è attiva")
			return
		}
		if s.cfg.Approver.Mode() == OOBModeApproval {
			if err := s.ensureAutoOTPAvailable(r.Context(), profile); err != nil {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
		}
	} else {
		switch s.cfg.OTPMode {
		case "explicit":
			if otp == "" {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", "OTP obbligatorio in modalità explicit")
				return
			}
		case "auto":
			if otp != "" {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", "OTP esplicito non ammesso in modalità auto")
				return
			}
		}
		if otp == "" {
			if err := s.ensureAutoOTPAvailable(r.Context(), profile); err != nil {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
		}
	}

	// Ensure the certificate is valid now (reads from cache without OTP).
	cached, err := s.getCertificate(r.Context(), req.CredentialID, profile)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	now := s.now()
	if cached.Cert == nil || now.Before(cached.Cert.NotBefore) || !now.Before(cached.Cert.NotAfter) {
		writeCSCError(w, http.StatusForbidden, "access_denied", "certificato non utilizzabile alla data corrente")
		return
	}

	ttl := s.cfg.SADTTL
	if req.ValidityPeriod > 0 {
		requested := time.Duration(req.ValidityPeriod) * time.Second
		if requested < ttl {
			if requested < time.Second {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", "validityPeriod non valido")
				return
			}
			ttl = requested
		}
	}

	// Out-of-band approval flow (CSC API v2.0 HTTP 202 + authorizeCheck).
	if s.cfg.Approver != nil {
		corrID, err := randomSecretToken()
		if err != nil {
			writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile generare identificativo richiesta")
			return
		}
		oobReq := OOBRequest{
			CorrelationID:    corrID,
			Prompt:           formatOOBPrompt(req.CredentialID, hashes, req.Description, s.cfg.Approver.Mode()),
			Mode:             s.cfg.Approver.Mode(),
			ExpiresInSeconds: int(s.cfg.ApprovalTimeout.Seconds()),
		}
		if s.cfg.WebhookCallbackSecret != "" {
			cbURL := s.cfg.WebhookCallbackURL
			if cbURL == "" && s.cfg.BaseURL != "" {
				cbURL = strings.TrimRight(s.cfg.BaseURL, "/") + cscOOBCallbackPath
			}
			if cbURL != "" {
				oobReq.CallbackURL = cbURL
				oobReq.CallbackToken = s.cfg.WebhookCallbackSecret
			}
		}
		started, err := s.cfg.Approver.Start(r.Context(), oobReq)
		if err != nil {
			writeCSCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", err.Error())
			return
		}
		handle, err := s.handles.create(req.CredentialID, hashes, hashAlgoOID, ttl, started.EventID, corrID, s.cfg.Approver.Mode(), s.cfg.ApprovalTimeout)
		if err != nil {
			s.cancelOOBAsync(started.EventID)
			writeCSCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", err.Error())
			return
		}
		w.Header().Set("Retry-After", "1")
		writeCSCJSON(w, http.StatusAccepted, cscAuthorizePendingResponse{Handle: handle})
		return
	}

	sad, expiresIn, err := s.sads.issue(req.CredentialID, hashes, hashAlgoOID, otp, ttl)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile emettere SAD")
		return
	}
	writeCSCJSON(w, http.StatusOK, cscAuthorizeResponse{
		SAD:       sad,
		ExpiresIn: expiresIn,
	})
}

func (s *CSCServer) handleCredentialsAuthorizeCheck(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Approver == nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "autorizzazione asincrona OOB non attiva su questo server")
		return
	}
	var req cscAuthorizeCheckRequest
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	handle := strings.TrimSpace(req.Handle)
	if handle == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro handle obbligatorio")
		return
	}

	pollFn := func(eventID string) (OOBStatus, error) {
		st, err := s.cfg.Approver.Poll(r.Context(), eventID)
		if err != nil && s.cfg.LogErr != nil {
			s.cfg.LogErr("polling Sidetone temporaneamente non riuscito: " + err.Error())
		}
		return st, err
	}

	res, expiredToCancel := s.handles.checkAndConsume(handle, pollFn, s.cfg.ApprovalPollInterval)
	for _, id := range expiredToCancel {
		s.cancelOOBAsync(id)
	}
	if res.CancelEventID != "" {
		s.cancelOOBAsync(res.CancelEventID)
	}

	switch res.Outcome {
	case authCheckPending:
		w.Header().Set("Retry-After", "1")
		writeCSCJSON(w, http.StatusAccepted, cscAuthorizePendingResponse{Handle: handle})
	case authCheckApproved:
		sad, expiresIn, err := s.sads.issue(res.CredentialID, res.Hashes, res.HashAlgoOID, res.OTP, res.SADTTL)
		if err != nil {
			writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile emettere SAD")
			return
		}
		writeCSCJSON(w, http.StatusOK, cscAuthorizeResponse{
			SAD:       sad,
			ExpiresIn: expiresIn,
		})
	case authCheckDenied:
		writeCSCError(w, http.StatusForbidden, "access_denied", "autorizzazione rifiutata dall'utente")
	case authCheckInvalidOTP:
		writeCSCError(w, http.StatusForbidden, "access_denied", "codice OTP ricevuto da Sidetone non valido: attese 6 o 8 cifre numeriche")
	case authCheckExpired:
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "richiesta di autorizzazione scaduta")
	default:
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "handle di autorizzazione non valido o già utilizzato")
	}
}

func (s *CSCServer) handleSidetoneCallback(w http.ResponseWriter, r *http.Request) {
	if !s.requireMethodPost(w, r) {
		return
	}
	auth := r.Header.Get("Authorization")
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") ||
		subtle.ConstantTimeCompare([]byte(strings.TrimSpace(parts[1])), []byte(s.cfg.WebhookCallbackSecret)) != 1 {
		writeCSCError(w, http.StatusUnauthorized, "invalid_token", "token Bearer callback non valido")
		return
	}
	var payload sidetoneCallbackPayload
	if err := decodeCSCJSON(w, r, false, &payload); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if strings.TrimSpace(payload.EventID) == "" || strings.TrimSpace(payload.Status) == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "campi eventId e status obbligatori")
		return
	}
	// Apply idempotently; always return 200 OK to authenticated Sidetone callbacks
	// so redeliveries for already-settled events stop cleanly.
	s.handles.applyCallback(payload.EventID, payload.CorrelationID, payload.toOOBStatus())
	writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *CSCServer) handleSignHash(w http.ResponseWriter, r *http.Request) {
	var req cscSignHashRequest
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.CredentialID == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro credentialID obbligatorio")
		return
	}
	if req.SAD == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro SAD obbligatorio")
		return
	}
	if req.OperationMode != "" && req.OperationMode != "S" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "modalità asincrona non supportata: usare operationMode=S")
		return
	}
	profile, ok, err := s.lookupProfile(req.CredentialID)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}
	if !ok {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "credentialID sconosciuto o non esposto")
		return
	}
	hashes, err := normalizeCSCHashes(req.Hashes, req.Hash)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	hashAlgoOID, err := normalizeCSCHashAlgo(req.HashAlgorithmOID, req.HashAlgo)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Load cached certificate first to validate signAlgo against the real key type
	// before consuming the single-use SAD.
	cached, err := s.getCertificate(r.Context(), req.CredentialID, profile)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	now := s.now()
	if cached.Cert == nil || now.Before(cached.Cert.NotBefore) || !now.Before(cached.Cert.NotAfter) {
		writeCSCError(w, http.StatusForbidden, "access_denied", "certificato non utilizzabile alla data corrente")
		return
	}
	if err := validateCSCSignAlgo(cached.Cert.PublicKey, req.SignAlgo, req.SignAlgoParams); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Atomically verify SCAL2 binding and mark the SAD consumed BEFORE contacting Aruba.
	explicitOTP, err := s.sads.consume(req.SAD, req.CredentialID, hashes, hashAlgoOID)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	sigs, err := s.signHashesRemote(r.Context(), req.CredentialID, profile, cached, hashes, explicitOTP)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	encoded := make([]string, len(sigs))
	for i, sig := range sigs {
		encoded[i] = base64.StdEncoding.EncodeToString(sig)
	}
	writeCSCJSON(w, http.StatusOK, cscSignHashResponse{Signatures: encoded})
}

func (s *CSCServer) signHashesRemote(ctx context.Context, profileName string, profile Profile, cached CachedCertificate, hashes [][]byte, explicitOTP string) ([][]byte, error) {
	// Serialize concurrent signing requests for the same profile in-process, then
	// acquire the cross-process profile lock so CLI invocations cannot collide.
	pmu := s.profileMutex(profileName)
	pmu.Lock()
	defer pmu.Unlock()

	account := profile.Account + "|" + profile.Item + "|" + profile.Key + "|" + profile.UsernameEnv
	var (
		unlock      func()
		otpUsedFile string
		err         error
	)
	stateDir := s.cfg.StateDir
	if stateDir == "" && len(s.cfg.InlineProfiles) > 0 {
		stateDir = os.TempDir()
	}
	if stateDir != "" {
		unlock, err = profileLockInDir(stateDir, account)
		if err != nil {
			return nil, err
		}
		otpUsedFile, err = otpUsedPathInDir(stateDir, account)
		if err != nil {
			unlock()
			return nil, err
		}
	} else {
		unlock, err = profileLock(s.cli.ConfigPath, account)
		if err != nil {
			return nil, err
		}
		otpUsedFile, err = otpUsedPath(s.cli.ConfigPath, account)
		if err != nil {
			unlock()
			return nil, err
		}
	}
	defer unlock()
	defer s.cli.onForcedExit(unlock)()
	creds, err := profile.Load(ctx)
	if err != nil {
		return nil, err
	}

	otp := explicitOTP
	if otp == "" {
		lastUsed := lastOTPUse(otpUsedFile)
		s.signMu.Lock()
		prev := s.lastOTPs[account]
		s.signMu.Unlock()

		notify := func(wait time.Duration) {
			if s.cfg.LogErr != nil {
				s.cfg.LogErr(fmt.Sprintf("OTP di questa finestra già usato per %s: attendo il prossimo codice (%s)", profileName, wait))
			}
		}
		otp, err = profile.Code(ctx, creds, prev, lastUsed, notify)
		if err != nil {
			return nil, err
		}
		if err := recordOTPUse(otpUsedFile, time.Now()); err != nil {
			return nil, err
		}
		s.signMu.Lock()
		s.lastOTPs[account] = otp
		s.signMu.Unlock()
	} else {
		if err := recordOTPUse(otpUsedFile, time.Now()); err != nil {
			return nil, err
		}
	}

	client, err := s.cli.soap(profile.Endpoint)
	if err != nil {
		return nil, err
	}
	session, err := client.Session(ctx, creds, otp)
	if err != nil {
		return nil, err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		client.Close(closeCtx, creds, session)
	}()

	if w := clockSkewWarning(client); w != "" && s.cfg.LogErr != nil {
		s.cfg.LogErr(w)
	}

	// Never retry SignHash automatically after sending (SEC-07).
	out := make([][]byte, len(hashes))
	for i, digest := range hashes {
		sig, err := client.SignHash(ctx, digest, creds, cached.CertID, otp, session)
		if err != nil {
			return nil, err
		}
		if err := verifyRawSignature(cached.Cert.PublicKey, digest, sig); err != nil {
			return nil, fail(4, "response", "firma remota non corrisponde al certificato o all'impronta richiesta")
		}
		out[i] = sig
	}
	return out, nil
}

func (s *CSCServer) lookupProfile(name string) (Profile, bool, error) {
	_, profiles, err := s.ExposedProfiles()
	if err != nil {
		return Profile{}, false, err
	}
	p, ok := profiles[name]
	return p, ok, nil
}

func (s *CSCServer) getCertificate(ctx context.Context, name string, profile Profile) (CachedCertificate, error) {
	cacheKey := name + "|" + profile.Endpoint + "|" + profile.Certificate
	return s.certCache.Get(ctx, cacheKey, func(ctx context.Context) (Certificate, []*x509.Certificate, error) {
		creds, err := profile.Load(ctx)
		if err != nil {
			return Certificate{}, nil, err
		}
		client, err := s.cli.soap(profile.Endpoint)
		if err != nil {
			return Certificate{}, nil, err
		}
		cert, err := client.Certificate(ctx, creds, profile.Certificate)
		if err != nil {
			return Certificate{}, nil, err
		}
		if w := clockSkewWarning(client); w != "" && s.cfg.LogErr != nil {
			s.cfg.LogErr(w)
		}
		pool := []*x509.Certificate{cert.Cert}
		chain := issuerChain(ctx, cert.Cert, &pool, s.cli.fetcher())
		return cert, chain, nil
	})
}

func (s *CSCServer) ensureAutoOTPAvailable(ctx context.Context, profile Profile) error {
	if profile.Store == "1password" || profile.OTPKey != "" {
		return nil
	}
	if profile.Store == "keychain" {
		creds, err := profile.Load(ctx)
		if err != nil {
			return err
		}
		if creds.OTPURI != "" {
			return nil
		}
	}
	if profile.Store == "env" {
		if profile.OTPUriEnv != "" {
			uri := strings.TrimSpace(os.Getenv(profile.OTPUriEnv))
			if uri != "" {
				if _, err := generateOTP(uri, s.now()); err != nil {
					return err
				}
				return nil
			}
		}
		return errors.New("nessun generatore auto-OTP configurato: impostare la variabile " + orNone(profile.OTPUriEnv) + " con un URI otpauth://totp oppure usare --sidetone-mode reply")
	}
	return errors.New("nessun generatore auto-OTP configurato per il profilo: passare il campo OTP nella richiesta")
}

func (s *CSCServer) buildCredentialInfo(name string, cached CachedCertificate, certsMode string, certInfo, authInfo bool, reqLang string) cscCredentialInfoResponse {
	now := s.now()
	valid := cached.Cert != nil && !now.Before(cached.Cert.NotBefore) && now.Before(cached.Cert.NotAfter)
	certStatus := "expired"
	if valid {
		certStatus = "valid"
	}

	ci := cscCertInfo{Status: certStatus}
	switch certsMode {
	case "single":
		if cached.Cert != nil {
			ci.Certificates = []string{base64.StdEncoding.EncodeToString(cached.Cert.Raw)}
		}
	case "chain":
		for _, c := range cached.Chain {
			ci.Certificates = append(ci.Certificates, base64.StdEncoding.EncodeToString(c.Raw))
		}
	}
	if certInfo && cached.Cert != nil {
		ci.SubjectDN = cached.Cert.Subject.String()
		ci.IssuerDN = cached.Cert.Issuer.String()
		ci.SerialNumber = formatCSCSerial(cached.Cert.SerialNumber)
		ci.ValidFrom = formatCSCTime(cached.Cert.NotBefore)
		ci.ValidTo = formatCSCTime(cached.Cert.NotAfter)
	}

	lang := "it-IT"
	if strings.HasPrefix(strings.ToLower(reqLang), "en") {
		lang = "en-US"
	}

	auth := cscAuthInfo{Mode: "explicit"}
	if s.cfg.Approver != nil {
		desc := "Conferma la firma tramite notifica push su Sidetone"
		if s.cfg.Approver.Mode() == OOBModeReply {
			desc = "Inserisci il codice OTP Aruba rispondendo alla notifica Sidetone"
		}
		if lang == "en-US" {
			desc = "Approve signing via Sidetone push notification"
			if s.cfg.Approver.Mode() == OOBModeReply {
				desc = "Enter your Aruba OTP code by replying to the Sidetone push notification"
			}
		}
		auth.Expression = "sidetone"
		auth.Objects = []cscAuthObject{{
			Type:        "ChallengeResponseOOB",
			ID:          "sidetone",
			Label:       "Sidetone",
			Description: desc,
		}}
	} else if s.cfg.OTPMode == "auto" {
		auth.Mode = "implicit"
	} else {
		auth.Expression = "OTP"
		if authInfo || s.cfg.OTPMode == "explicit" {
			desc := "Codice OTP Aruba"
			if s.cfg.OTPMode == "any" {
				desc = "Codice OTP Aruba (opzionale se configurato auto-OTP sul profilo)"
			}
			auth.Objects = []cscAuthObject{{
				Type:        "Password",
				ID:          "OTP",
				Label:       "OTP",
				Description: desc,
				Format:      "N",
				Generator:   "totp",
			}}
		}
	}

	var keyMeta cscKeyInfo
	if cached.Cert != nil {
		keyMeta = cscKeyMetadata(cached.Cert.PublicKey, valid)
	} else {
		keyMeta = cscKeyInfo{Status: "disabled"}
	}

	return cscCredentialInfoResponse{
		Description: "Profilo aruba-sign: " + name,
		Key:         keyMeta,
		Cert:        ci,
		Auth:        auth,
		SCAL:        "2",
		Multisign:   cscMaxHashes,
		Lang:        lang,
	}
}

func (s *CSCServer) writeUpstreamError(w http.ResponseWriter, err error) {
	msg := safeError(err)
	kind := errorKind(err)
	switch ExitCode(err) {
	case 2:
		writeCSCError(w, http.StatusBadRequest, "invalid_request", msg)
	case 3:
		if kind == "locked" {
			writeCSCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", msg)
			return
		}
		writeCSCError(w, http.StatusForbidden, "access_denied", msg)
	case 4:
		if kind == "aruba_rejected" {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", msg)
			return
		}
		writeCSCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", msg)
	default:
		writeCSCError(w, http.StatusInternalServerError, "server_error", msg)
	}
}
