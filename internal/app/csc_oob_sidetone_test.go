package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

type mockSidetoneEvent struct {
	ID            string
	Title         string
	Body          string
	URL           string
	Kind          string // "approval" | "text" | "reply"
	Status        string // "pending" | "approved" | "denied" | "replied" | "expired" | "canceled"
	ReplyText     string
	CorrelationID string
	CallbackURL   string
	CallbackToken string
	Canceled      bool
	Withdrawn     bool
}

type mockSidetoneServer struct {
	t           *testing.T
	srv         *httptest.Server
	wantToken   string
	isWebhook   bool
	deliverZero bool

	mu        sync.Mutex
	seq       int
	events    map[string]*mockSidetoneEvent
	lastEvent string
	pollCount int
}

func newMockSidetoneServer(t *testing.T, token string) *mockSidetoneServer {
	t.Helper()
	m := &mockSidetoneServer{
		t:         t,
		wantToken: token,
		isWebhook: strings.HasPrefix(token, "whk_"),
		events:    map[string]*mockSidetoneEvent{},
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockSidetoneServer) URL() string { return m.srv.URL }

func (m *mockSidetoneServer) last() *mockSidetoneEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastEvent == "" {
		return nil
	}
	ev := m.events[m.lastEvent]
	if ev == nil {
		return nil
	}
	cp := *ev
	return &cp
}

func (m *mockSidetoneServer) get(id string) *mockSidetoneEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev := m.events[id]
	if ev == nil {
		return nil
	}
	cp := *ev
	return &cp
}

func (m *mockSidetoneServer) setStatus(id, status, replyText string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ev, ok := m.events[id]; ok {
		ev.Status = status
		ev.ReplyText = replyText
	}
}

func (m *mockSidetoneServer) polls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pollCount
}

func (m *mockSidetoneServer) handle(w http.ResponseWriter, r *http.Request) {
	if m.isWebhook {
		m.handleWebhookAPI(w, r)
		return
	}
	m.handleAgentAPI(w, r)
}

func (m *mockSidetoneServer) handleWebhookAPI(w http.ResponseWriter, r *http.Request) {
	prefix := "/hooks/" + m.wantToken
	if !strings.HasPrefix(r.URL.Path, prefix) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Unknown webhook"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)

	if r.Method == http.MethodPost && rest == "" {
		var req sidetoneWebhookSendRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.seq++
		id := fmt.Sprintf("evt_test_%d", m.seq)
		ev := &mockSidetoneEvent{
			ID:     id,
			Title:  req.Title,
			Body:   req.Body,
			URL:    req.URL,
			Status: "pending",
		}
		if req.Response != nil {
			ev.Kind = req.Response.Type
			ev.CorrelationID = req.Response.CorrelationID
			if req.Response.Callback != nil {
				ev.CallbackURL = req.Response.Callback.URL
				ev.CallbackToken = req.Response.Callback.Token
			}
		}
		m.events[id] = ev
		m.lastEvent = id
		delivered := 1
		if m.deliverZero {
			delivered = 0
		}
		m.mu.Unlock()

		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":        true,
			"eventId":   id,
			"delivered": delivered,
			"response":  map[string]any{"status": "pending"},
		})
		return
	}

	if strings.HasPrefix(rest, "/events/") {
		tail := strings.TrimPrefix(rest, "/events/")
		parts := strings.Split(tail, "/")
		id := parts[0]

		m.mu.Lock()
		ev, ok := m.events[id]
		if !ok {
			m.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet && len(parts) == 1 {
			m.pollCount++
			status := ev.Status
			reply := ev.ReplyText
			corr := ev.CorrelationID
			m.mu.Unlock()
			var textPtr *string
			if status == "replied" {
				textPtr = &reply
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"event": map[string]any{
					"id": id,
					"response": map[string]any{
						"status":        status,
						"text":          textPtr,
						"correlationId": corr,
					},
				},
			})
			return
		}
		if r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "cancel" {
			wasPending := ev.Status == "pending"
			ev.Canceled = true
			if wasPending {
				ev.Status = "canceled"
			}
			m.mu.Unlock()
			if !wasPending {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "canceled"})
			return
		}
		if r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "withdraw" {
			ev.Withdrawn = true
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "eventId": id, "status": "withdrawn", "accepted": 1})
			return
		}
		m.mu.Unlock()
	}

	w.WriteHeader(http.StatusNotFound)
}

func (m *mockSidetoneServer) handleAgentAPI(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+m.wantToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/agent/interactions" {
		var req sidetoneAgentInteractionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.seq++
		id := fmt.Sprintf("int_test_%d", m.seq)
		ev := &mockSidetoneEvent{
			ID:     id,
			Title:  req.Title,
			Body:   req.Prompt,
			Kind:   req.Kind,
			Status: "pending",
		}
		m.events[id] = ev
		m.lastEvent = id
		accepted := 1
		if m.deliverZero {
			accepted = 0
		}
		m.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"interaction": map[string]any{
				"id":     id,
				"kind":   req.Kind,
				"status": "pending",
			},
			"accepted": accepted,
		})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/agent/interactions/") {
		tail := strings.TrimPrefix(r.URL.Path, "/api/agent/interactions/")
		parts := strings.Split(tail, "/")
		id := parts[0]

		m.mu.Lock()
		ev, ok := m.events[id]
		if !ok {
			m.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet && len(parts) == 1 {
			m.pollCount++
			status := ev.Status
			reply := ev.ReplyText
			kind := ev.Kind
			m.mu.Unlock()
			var respPtr *string
			if status == "replied" {
				respPtr = &reply
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"interaction": map[string]any{
					"id":       id,
					"kind":     kind,
					"status":   status,
					"response": respPtr,
				},
			})
			return
		}
		if r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "cancel" {
			ev.Canceled = true
			if ev.Status == "pending" {
				ev.Status = "canceled"
			}
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"interaction": map[string]any{"id": id, "status": "canceled"},
			})
			return
		}
		m.mu.Unlock()
	}
	w.WriteHeader(http.StatusNotFound)
}

func newTestCSCOOBHarness(t *testing.T, stToken string, mode OOBApprovalMode, withWebhook bool, withTOTPSeed bool) (*CSCServer, *mockSidetoneServer, *cscFakeAruba, testPKI, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	keyring.MockInit()

	const aiaURL = "http://ca.example.invalid/root.cer"
	signer := testPKIWithAIA(t, "Mario Rossi", aiaURL, false)
	fake := newCSCFakeAruba(t, signer)

	t.Setenv("TEST_ARUBA_USER", "test-user")
	t.Setenv("TEST_ARUBA_PASS", "test-password")
	otpEnv := ""
	if withTOTPSeed {
		otpEnv = "TEST_ARUBA_OTP_URI"
		t.Setenv(otpEnv, "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=1")
	}

	mockST := newMockSidetoneServer(t, stToken)
	stClient, err := NewSidetoneClient(SidetoneConfig{
		BaseURL: mockST.URL(),
		Token:   stToken,
		Mode:    mode,
		Title:   "aruba-sign-test",
	})
	if err != nil {
		t.Fatalf("NewSidetoneClient: %v", err)
	}

	now := time.Now().UTC()
	cli := &CLI{
		ConfigPath: filepath.Join(dir, "unused-profiles.json"),
		Out:        io.Discard,
		Err:        io.Discard,
		clientFactory: func(string) (*SOAPClient, error) {
			return fake.client(), nil
		},
		revocationFetch: func(_ context.Context, addr, _ string, _ []byte, _ string) ([]byte, error) {
			if addr == aiaURL {
				return signer.Root.Raw, nil
			}
			return nil, fmt.Errorf("offline")
		},
	}

	cfg := CSCServerConfig{
		BaseURL: "https://sign.example.test",
		Token:   "csc-bearer-secret-token-0123456789",
		InlineProfiles: map[string]Profile{
			"personale": {
				Store:       "env",
				UsernameEnv: "TEST_ARUBA_USER",
				PasswordEnv: "TEST_ARUBA_PASS",
				OTPUriEnv:   otpEnv,
				Domain:      "firma",
				Endpoint:    DefaultEndpoint,
				OTPPeriod:   1,
			},
		},
		StateDir:             dir,
		OTPMode:              "any",
		SADTTL:               60 * time.Second,
		CertCacheTTL:         time.Hour,
		Approver:             stClient,
		ApprovalTimeout:      180 * time.Second,
		ApprovalPollInterval: 10 * time.Millisecond,
		Now:                  func() time.Time { return now },
	}
	if withWebhook {
		cfg.WebhookCallbackSecret = "sidetone-callback-secret-0123456789"
	}

	srv, err := NewCSCServer(cli, cfg)
	if err != nil {
		t.Fatalf("NewCSCServer: %v", err)
	}
	return srv, mockST, fake, signer, &now
}

func cscPostJSON(t *testing.T, h http.Handler, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(http.MethodPost, path, rdr)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestCSCOOBDiscoveryAndCredentialsInfo(t *testing.T) {
	srv, _, _, _, _ := newTestCSCOOBHarness(t, "whk_test_token_123456", OOBModeApproval, true, true)
	const tok = "csc-bearer-secret-token-0123456789"

	rec := cscPostJSON(t, srv, "/csc/v2/info", "", map[string]any{"lang": "en-US"})
	if rec.Code != http.StatusOK {
		t.Fatalf("info status=%d body=%s", rec.Code, rec.Body.String())
	}
	var info cscInfoResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.OAuth2 != "https://sign.example.test" {
		t.Fatalf("unexpected oauth2 url: %q", info.OAuth2)
	}
	foundCheck := false
	for _, m := range info.Methods {
		if m == "credentials/authorizeCheck" {
			foundCheck = true
		}
	}
	if !foundCheck {
		t.Fatalf("expected credentials/authorizeCheck in methods, got %v", info.Methods)
	}

	rec = cscPostJSON(t, srv, "/csc/v2/credentials/info", tok, map[string]any{
		"credentialID": "personale",
		"certificates": "chain",
		"authInfo":     true,
		"lang":         "en-US",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("credentials/info status=%d body=%s", rec.Code, rec.Body.String())
	}
	var cinfo cscCredentialInfoResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cinfo); err != nil {
		t.Fatal(err)
	}
	if cinfo.Auth.Mode != "explicit" || cinfo.Auth.Expression != "sidetone" || len(cinfo.Auth.Objects) != 1 {
		t.Fatalf("unexpected OOB auth metadata: %+v", cinfo.Auth)
	}
	if cinfo.Auth.Objects[0].Type != "ChallengeResponseOOB" || cinfo.Auth.Objects[0].ID != "sidetone" {
		t.Fatalf("unexpected OOB auth object: %+v", cinfo.Auth.Objects[0])
	}
	if len(cinfo.Cert.Certificates) != 2 {
		t.Fatalf("expected 2-cert AIA chain, got %d", len(cinfo.Cert.Certificates))
	}
}

// TestCSCOOBDarklineApprovalFlow verifies the complete Darkline v1.9.1+ OOB flow
// in Mode 1 (Sidetone 1-tap approval + server-side auto-OTP generated ONLY after
// explicit user approval), including polling and SCAL2 binding.
func TestCSCOOBDarklineApprovalFlow(t *testing.T) {
	srv, mockST, fake, signer, now := newTestCSCOOBHarness(t, "whk_test_token_123456", OOBModeApproval, false, true)
	const tok = "csc-bearer-secret-token-0123456789"

	d1 := sha256.Sum256([]byte("documento-uno"))
	d2 := sha256.Sum256([]byte("documento-due"))
	h1 := base64.StdEncoding.EncodeToString(d1[:])
	h2 := base64.StdEncoding.EncodeToString(d2[:])

	// In-band OTP must be rejected when OOB approval is active (no OOB bypass).
	rec := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    1,
		"hashes":           []string{h1},
		"hashAlgorithmOID": oidSHA256,
		"OTP":              "12345678",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting in-band OTP under OOB, got %d: %s", rec.Code, rec.Body.String())
	}

	// Step 1: Darkline calls credentials/authorize -> expects HTTP 202 + handle.
	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    2,
		"hashes":           []string{h1, h2},
		"hashAlgorithmOID": oidSHA256,
		"description":      "Contratto.pdf\nAllegato",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", rec.Code, rec.Body.String())
	}
	var pending cscAuthorizePendingResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil || pending.Handle == "" {
		t.Fatalf("missing handle in 202 response: %s", rec.Body.String())
	}

	// Verify Sidetone received clear human details (profile, count, short hashes, sanitized description).
	ev := mockST.last()
	if ev == nil || ev.Kind != "approval" {
		t.Fatalf("unexpected Sidetone event: %+v", ev)
	}
	if !strings.Contains(ev.Body, "personale") || !strings.Contains(ev.Body, "2 impronte") ||
		!strings.Contains(ev.Body, "Contratto.pdf Allegato") ||
		!strings.Contains(ev.Body, shortHashFingerprint(d1[:])) {
		t.Fatalf("Sidetone prompt missing expected details:\n%s", ev.Body)
	}
	// Crucial security property: NO ARSS session or SignHash has been triggered yet!
	if fake.callCount("opensession") != 0 || fake.callCount("signhash") != 0 {
		t.Fatalf("ARSS must not be contacted before user approves: %+v", fake.calls)
	}

	// Step 2: Darkline polls authorizeCheck while still pending -> HTTP 202.
	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": pending.Handle})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 while pending, got %d: %s", rec.Code, rec.Body.String())
	}

	// Step 3: User taps Approve on iPhone; advance clock past poll throttle.
	mockST.setStatus(ev.ID, "approved", "")
	*now = now.Add(2 * time.Second)

	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": pending.Handle})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after approval, got %d: %s", rec.Code, rec.Body.String())
	}
	var authResp cscAuthorizeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &authResp); err != nil || authResp.SAD == "" || authResp.ExpiresIn <= 0 {
		t.Fatalf("invalid SAD response: %s", rec.Body.String())
	}

	// Step 4: Reusing the same handle must fail (atomic single-use).
	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": pending.Handle})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on handle replay, got %d: %s", rec.Code, rec.Body.String())
	}

	// Step 5: SCAL2 enforcement — mismatched hash must be rejected on signHash (without consuming SAD? No, mismatch rejects).
	wrongHash := sha256.Sum256([]byte("tampered"))
	rec = cscPostJSON(t, srv, "/csc/v2/signatures/signHash", tok, map[string]any{
		"credentialID":     "personale",
		"SAD":              authResp.SAD,
		"hashes":           []string{base64.StdEncoding.EncodeToString(wrongHash[:]), h2},
		"hashAlgorithmOID": oidSHA256,
		"signAlgo":         oidSHA256WithRSA,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SCAL2 hash mismatch, got %d: %s", rec.Code, rec.Body.String())
	}

	// Step 6: Valid signHash with exact bound hashes -> succeeds and generates auto-OTP now!
	rec = cscPostJSON(t, srv, "/csc/v2/signatures/signHash", tok, map[string]any{
		"credentialID":     "personale",
		"SAD":              authResp.SAD,
		"hashes":           []string{h1, h2},
		"hashAlgorithmOID": oidSHA256,
		"signAlgo":         oidSHA256WithRSA,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("signHash failed: %d: %s", rec.Code, rec.Body.String())
	}
	var sigResp cscSignHashResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &sigResp); err != nil || len(sigResp.Signatures) != 2 {
		t.Fatalf("invalid signatures response: %s", rec.Body.String())
	}
	for i, d := range [][]byte{d1[:], d2[:]} {
		rawSig, err := base64.StdEncoding.DecodeString(sigResp.Signatures[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := rsa.VerifyPKCS1v15(&signer.Key.PublicKey, crypto.SHA256, d, rawSig); err != nil {
			t.Fatalf("signature %d verification failed: %v", i, err)
		}
	}
	if fake.callCount("opensession") != 1 || fake.callCount("signhash") != 2 || fake.callCount("closesession") != 1 {
		t.Fatalf("unexpected ARSS calls: %+v", fake.calls)
	}
	if len(fake.lastOTP()) != 8 {
		t.Fatalf("expected server-generated 8-digit TOTP after approval, got %q", fake.lastOTP())
	}
}

// TestCSCOOBSidetoneReplyOTPMode verifies Mode 2 (user enters Aruba OTP directly
// in Sidetone push reply; NO TOTP seed configured on the server) across both
// Webhook API (whk_...) and Agent API (hark_...).
func TestCSCOOBSidetoneReplyOTPMode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		token    string
		wantKind string
	}{
		{name: "webhook-api", token: "whk_reply_token_123456", wantKind: "text"},
		{name: "agent-api", token: "hark_agent_token_123456", wantKind: "reply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Note: withTOTPSeed=false -> NO seed on server!
			srv, mockST, fake, signer, now := newTestCSCOOBHarness(t, tc.token, OOBModeReply, false, false)
			const tok = "csc-bearer-secret-token-0123456789"

			digest := sha256.Sum256([]byte("reply-mode-pdf"))
			h := base64.StdEncoding.EncodeToString(digest[:])

			rec := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
				"credentialID":     "personale",
				"numSignatures":    1,
				"hashes":           []string{h},
				"hashAlgorithmOID": oidSHA256,
			})
			if rec.Code != http.StatusAccepted {
				t.Fatalf("authorize status=%d body=%s", rec.Code, rec.Body.String())
			}
			var pending cscAuthorizePendingResponse
			_ = json.Unmarshal(rec.Body.Bytes(), &pending)

			ev := mockST.last()
			if ev == nil || ev.Kind != tc.wantKind {
				t.Fatalf("expected Sidetone kind %q, got %+v", tc.wantKind, ev)
			}

			// User replies with 8-digit OTP (with a space in the middle).
			mockST.setStatus(ev.ID, "replied", "8765 4321")
			*now = now.Add(time.Second)

			rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": pending.Handle})
			if rec.Code != http.StatusOK {
				t.Fatalf("authorizeCheck status=%d body=%s", rec.Code, rec.Body.String())
			}
			var authResp cscAuthorizeResponse
			_ = json.Unmarshal(rec.Body.Bytes(), &authResp)

			rec = cscPostJSON(t, srv, "/csc/v2/signatures/signHash", tok, map[string]any{
				"credentialID":     "personale",
				"SAD":              authResp.SAD,
				"hashes":           []string{h},
				"hashAlgorithmOID": oidSHA256,
				"signAlgo":         oidSHA256WithRSA,
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("signHash status=%d body=%s", rec.Code, rec.Body.String())
			}
			var sigResp cscSignHashResponse
			_ = json.Unmarshal(rec.Body.Bytes(), &sigResp)
			rawSig, _ := base64.StdEncoding.DecodeString(sigResp.Signatures[0])
			if err := rsa.VerifyPKCS1v15(&signer.Key.PublicKey, crypto.SHA256, digest[:], rawSig); err != nil {
				t.Fatalf("verify sig: %v", err)
			}
			if fake.lastOTP() != "87654321" {
				t.Fatalf("expected Aruba ARSS to receive user's Sidetone OTP 87654321, got %q", fake.lastOTP())
			}

			// Invalid non-numeric OTP reply -> 403 access_denied without leaking reply text.
			rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
				"credentialID":     "personale",
				"numSignatures":    1,
				"hashes":           []string{h},
				"hashAlgorithmOID": oidSHA256,
			})
			var p2 cscAuthorizePendingResponse
			_ = json.Unmarshal(rec.Body.Bytes(), &p2)
			ev2 := mockST.last()
			mockST.setStatus(ev2.ID, "replied", "secret-wrong-text")
			*now = now.Add(time.Second)

			rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": p2.Handle})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for invalid OTP reply, got %d: %s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secret-wrong-text") {
				t.Fatalf("reply text leaked in error response: %s", rec.Body.String())
			}
		})
	}
}

func TestCSCOOBWebhookCallbackAuthAndIdempotency(t *testing.T) {
	srv, mockST, _, _, _ := newTestCSCOOBHarness(t, "whk_cb_token_123456", OOBModeApproval, true, true)
	const tok = "csc-bearer-secret-token-0123456789"
	const cbSecret = "sidetone-callback-secret-0123456789"

	digest := sha256.Sum256([]byte("webhook-doc"))
	h := base64.StdEncoding.EncodeToString(digest[:])

	rec := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    1,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("authorize failed: %d %s", rec.Code, rec.Body.String())
	}
	var pending cscAuthorizePendingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &pending)

	ev := mockST.last()
	if ev.CallbackURL != "https://sign.example.test"+cscOOBCallbackPath || ev.CallbackToken != cbSecret {
		t.Fatalf("unexpected callback config sent to Sidetone: url=%q token=%q", ev.CallbackURL, ev.CallbackToken)
	}

	cbPayload := map[string]any{
		"type":          "notification.response",
		"eventId":       ev.ID,
		"correlationId": ev.CorrelationID,
		"kind":          "approval",
		"status":        "approved",
		"action":        "approve",
		"text":          nil,
	}

	// Wrong Bearer secret -> 401 and handle stays pending.
	rec = cscPostJSON(t, srv, cscOOBCallbackPath, "wrong-secret-0123456789", cbPayload)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong callback secret, got %d", rec.Code)
	}
	rec = cscPostJSON(t, srv, cscOOBCallbackPath, "", cbPayload)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing callback secret, got %d", rec.Code)
	}

	// Valid Bearer secret -> 200 OK.
	rec = cscPostJSON(t, srv, cscOOBCallbackPath, cbSecret, cbPayload)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid callback, got %d: %s", rec.Code, rec.Body.String())
	}
	// Duplicate redelivery -> still 200 OK (idempotent).
	rec = cscPostJSON(t, srv, cscOOBCallbackPath, cbSecret, cbPayload)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for redelivered callback, got %d", rec.Code)
	}

	// authorizeCheck returns SAD immediately without needing to poll Sidetone!
	pollsBefore := mockST.polls()
	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": pending.Handle})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after webhook callback, got %d: %s", rec.Code, rec.Body.String())
	}
	if mockST.polls() != pollsBefore {
		t.Fatalf("expected zero Sidetone polls after webhook settled handle, got %d", mockST.polls()-pollsBefore)
	}
}

func TestCSCOOBConcurrentAuthorizeCheckSingleUse(t *testing.T) {
	srv, mockST, _, _, now := newTestCSCOOBHarness(t, "whk_race_token_123456", OOBModeApproval, false, true)
	const tok = "csc-bearer-secret-token-0123456789"

	digest := sha256.Sum256([]byte("race-doc"))
	h := base64.StdEncoding.EncodeToString(digest[:])

	rec := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    1,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
	})
	var pending cscAuthorizePendingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &pending)

	ev := mockST.last()
	mockST.setStatus(ev.ID, "approved", "")
	*now = now.Add(time.Second)

	const workers = 12
	var okCount atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			r := cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": pending.Handle})
			if r.Code == http.StatusOK {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 1 {
		t.Fatalf("expected exactly 1 authorizeCheck to issue a SAD, got %d", okCount.Load())
	}
}

func TestCSCOOBDeniedExpiredAndWithdrawCleanup(t *testing.T) {
	srv, mockST, _, _, now := newTestCSCOOBHarness(t, "whk_cleanup_token_123456", OOBModeApproval, false, true)
	const tok = "csc-bearer-secret-token-0123456789"
	digest := sha256.Sum256([]byte("cleanup-doc"))
	h := base64.StdEncoding.EncodeToString(digest[:])

	// 1. User denies -> 403 access_denied.
	rec := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    1,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
	})
	var p1 cscAuthorizePendingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &p1)
	ev1 := mockST.last()
	mockST.setStatus(ev1.ID, "denied", "")
	*now = now.Add(time.Second)

	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": p1.Handle})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 access_denied, got %d: %s", rec.Code, rec.Body.String())
	}
	var errResp cscErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &errResp)
	if errResp.Error != "access_denied" {
		t.Fatalf("expected error=access_denied, got %+v", errResp)
	}

	// 2. Expiry detected by sweeper -> cancels & withdraws notification on Sidetone!
	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    1,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
	})
	var p2 cscAuthorizePendingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &p2)
	ev2 := mockST.last()

	*now = now.Add(181 * time.Second)
	srv.SweepExpired(context.Background())

	gotEv2 := mockST.get(ev2.ID)
	if !gotEv2.Canceled || !gotEv2.Withdrawn {
		t.Fatalf("expected expired event to be canceled and withdrawn on Sidetone: %+v", gotEv2)
	}

	// Polling the expired handle now returns 400 invalid_request.
	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", tok, map[string]any{"handle": p2.Handle})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for expired handle, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Shutdown CancelAllPending withdraws any active pending prompt.
	rec = cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tok, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    1,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
	})
	ev3 := mockST.last()
	srv.CancelAllPending()
	gotEv3 := mockST.get(ev3.ID)
	if !gotEv3.Canceled || !gotEv3.Withdrawn {
		t.Fatalf("expected shutdown to cancel and withdraw pending event: %+v", gotEv3)
	}
}

func TestSidetoneClientSecurityAndSanitization(t *testing.T) {
	// Reject non-HTTPS non-loopback Sidetone URL.
	if _, err := NewSidetoneClient(SidetoneConfig{
		BaseURL: "http://sidetone.example.com",
		Token:   "whk_secret_token_999",
		Mode:    OOBModeApproval,
	}); err == nil {
		t.Fatal("expected non-loopback http Sidetone URL to be rejected")
	}

	// Redirect must not be followed and token must never appear in error strings.
	const secretToken = "whk_super_secret_never_leak_123456"
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example.invalid/", http.StatusFound)
	}))
	defer redirSrv.Close()

	client, err := NewSidetoneClient(SidetoneConfig{
		BaseURL: redirSrv.URL,
		Token:   secretToken,
		Mode:    OOBModeApproval,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Start(context.Background(), OOBRequest{Prompt: "test", Mode: OOBModeApproval})
	if err == nil {
		t.Fatal("expected redirect error")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("Sidetone token leaked in redirect error: %v", err)
	}

	// Unreachable server error must also never leak webhook token URL.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()
	deadClient, err := NewSidetoneClient(SidetoneConfig{
		BaseURL: deadURL,
		Token:   secretToken,
		Mode:    OOBModeApproval,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = deadClient.Start(context.Background(), OOBRequest{Prompt: "test", Mode: OOBModeApproval})
	if err == nil {
		t.Fatal("expected network error")
	}
	if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), "/hooks/") {
		t.Fatalf("Sidetone token/URL leaked in network error: %v", err)
	}

	// delivered=0 must fail cleanly and cancel/withdraw the event.
	mockST := newMockSidetoneServer(t, secretToken)
	mockST.deliverZero = true
	zeroClient, err := NewSidetoneClient(SidetoneConfig{
		BaseURL: mockST.URL(),
		Token:   secretToken,
		Mode:    OOBModeApproval,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zeroClient.Start(context.Background(), OOBRequest{Prompt: "test", Mode: OOBModeApproval}); err == nil {
		t.Fatal("expected error when delivered=0")
	}
	if ev := mockST.last(); ev == nil || !ev.Canceled || !ev.Withdrawn {
		t.Fatalf("expected delivered=0 event to be canceled+withdrawn: %+v", ev)
	}
}

func TestCSCHealthzAndContainerModeSecurity(t *testing.T) {
	srv, _, _, _, _ := newTestCSCOOBHarness(t, "whk_hc_token_123456", OOBModeApproval, false, true)

	// /healthz unauthenticated GET & HEAD -> 200 OK; POST -> 405.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "/healthz", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("/healthz %s status=%d", method, rec.Code)
		}
		if method == http.MethodGet && rec.Body.String() != "ok\n" {
			t.Fatalf("unexpected /healthz body: %q", rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("/healthz POST expected 405, got %d", rec.Code)
	}

	// Test CLI `csc healthcheck` subcommand against a live httptest server.
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()
	if err := Run(context.Background(), []string{"csc", "healthcheck", "--url", httpSrv.URL + "/healthz"}, io.Discard, io.Discard); err != nil {
		t.Fatalf("csc healthcheck failed: %v", err)
	}
	if err := Run(context.Background(), []string{"csc", "healthcheck", "--url", httpSrv.URL + "/csc/v2/info"}, io.Discard, io.Discard); ExitCode(err) != 4 {
		t.Fatalf("expected exit 4 on non-200 healthcheck, got %v (code %d)", err, ExitCode(err))
	}

	// Test container / reverse-proxy flag guards (all must fail with exit 2).
	t.Setenv("TEST_CSC_TOK", "strong-bearer-token-0123456789")
	badCases := [][]string{
		// Non-loopback without --allow-non-loopback
		{"csc", "serve", "--listen", "0.0.0.0:8080", "--tls=false", "--token-env", "TEST_CSC_TOK", "--env-profile", "p"},
		// --allow-non-loopback without --listen
		{"csc", "serve", "--allow-non-loopback", "--tls=false", "--public-url", "https://sign.example.com", "--token-env", "TEST_CSC_TOK", "--env-profile", "p"},
		// --allow-non-loopback without explicit token
		{"csc", "serve", "--allow-non-loopback", "--listen", "0.0.0.0:8080", "--tls=false", "--public-url", "https://sign.example.com", "--env-profile", "p"},
		// --allow-non-loopback with --tls=false without --public-url
		{"csc", "serve", "--allow-non-loopback", "--listen", "0.0.0.0:8080", "--tls=false", "--token-env", "TEST_CSC_TOK", "--env-profile", "p"},
		// --allow-non-loopback with --tls=true without --tls-cert/--tls-key
		{"csc", "serve", "--allow-non-loopback", "--listen", "0.0.0.0:8080", "--tls=true", "--token-env", "TEST_CSC_TOK", "--env-profile", "p"},
		// --public-url non-HTTPS
		{"csc", "serve", "--allow-non-loopback", "--listen", "0.0.0.0:8080", "--tls=false", "--public-url", "http://sign.example.com", "--token-env", "TEST_CSC_TOK", "--env-profile", "p"},
		// Inline secret value passed to --token-env instead of var name
		{"csc", "serve", "--token-env", "my-secret=1234567890123456", "--env-profile", "p"},
		// --sidetone-webhook without --public-url
		{"csc", "serve", "--sidetone-mode", "approval", "--sidetone-token-env", "TEST_CSC_TOK", "--sidetone-webhook", "--env-profile", "p"},
	}
	for _, args := range badCases {
		err := Run(context.Background(), args, io.Discard, io.Discard)
		if ExitCode(err) != 2 {
			t.Errorf("args %v: expected exit 2, got %v (code %d)", args, err, ExitCode(err))
		}
	}
}

func TestProfileAddStoreEnvAndHeadlessCSCServe(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "profiles.json")

	// Reject secret-like value in --username-env.
	if err := Run(context.Background(), []string{
		"--config", cfgPath, "profile", "add", "bad", "--store", "env", "--username-env", "user=secret",
	}, io.Discard, io.Discard); ExitCode(err) != 2 {
		t.Fatalf("expected exit 2 for invalid env var name, got %v", err)
	}

	// Valid --store env profile writes only variable names, never values.
	if err := Run(context.Background(), []string{
		"--config", cfgPath, "profile", "add", "coolify", "--store", "env",
		"--username-env", "MY_ARUBA_USER", "--password-env", "MY_ARUBA_PASS", "--otp-uri-env", "MY_ARUBA_OTP",
	}, io.Discard, io.Discard); err != nil {
		t.Fatalf("profile add --store env failed: %v", err)
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var loaded Config
	if err := strictJSON(rawCfg, &loaded); err != nil {
		t.Fatalf("saved profiles.json failed strictJSON: %v", err)
	}
	p := loaded.Profiles["coolify"]
	if p.Store != "env" || p.UsernameEnv != "MY_ARUBA_USER" || p.PasswordEnv != "MY_ARUBA_PASS" || p.OTPUriEnv != "MY_ARUBA_OTP" {
		t.Fatalf("unexpected env profile: %+v", p)
	}

	// End-to-end headless `csc serve` with --allow-non-loopback, --tls=false,
	// --public-url, --env-profile (no profiles.json!), --state-dir, Sidetone webhook.
	const cscTok = "coolify-bearer-secret-token-9876543210"
	const stTok = "whk_coolify_sidetone_token_123456"
	t.Setenv("COOLIFY_CSC_TOKEN", cscTok)
	t.Setenv("COOLIFY_SIDETONE_TOKEN", stTok)
	t.Setenv("ARUBA_USERNAME", "test-user")
	t.Setenv("ARUBA_PASSWORD", "test-password")
	t.Setenv("ARUBA_OTP_URI", "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=1")

	mockST := newMockSidetoneServer(t, stTok)
	signer := testPKIWithAIA(t, "Giulia Bianchi", "http://ca.example.invalid/r.cer", false)
	fake := newCSCFakeAruba(t, signer)

	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	cli := &CLI{
		JSON: true,
		Out:  outW,
		Err:  &errBuf,
		clientFactory: func(string) (*SOAPClient, error) {
			return fake.client(), nil
		},
		revocationFetch: func(_ context.Context, _ string, _ string, _ []byte, _ string) ([]byte, error) {
			return nil, fmt.Errorf("offline")
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := cli.run(ctx, []string{
			"--json", "csc", "serve",
			"--allow-non-loopback",
			"--listen", "127.0.0.1:0",
			"--tls=false",
			"--public-url", "https://sign.coolify.example",
			"--token-env", "COOLIFY_CSC_TOKEN",
			"--env-profile", "personale",
			"--state-dir", dir,
			"--sidetone-mode", "approval",
			"--sidetone-token-env", "COOLIFY_SIDETONE_TOKEN",
			"--sidetone-url", mockST.URL(),
			"--sidetone-webhook",
		})
		outW.Close()
		done <- err
	}()

	var startup map[string]any
	if err := json.NewDecoder(outR).Decode(&startup); err != nil {
		cancel()
		<-done
		t.Fatalf("decode startup JSON: %v (stderr=%s)", err, errBuf.String())
	}
	if startup["url"] != "https://sign.coolify.example" {
		t.Fatalf("unexpected advertised url: %v", startup["url"])
	}
	if startup["sidetone_callback_url"] != "https://sign.coolify.example"+cscOOBCallbackPath {
		t.Fatalf("unexpected callback url: %v", startup["sidetone_callback_url"])
	}
	// Secrets MUST NEVER appear in startup JSON!
	startupBytes, _ := json.Marshal(startup)
	if strings.Contains(string(startupBytes), cscTok) || strings.Contains(string(startupBytes), stTok) {
		t.Fatalf("secret leaked in startup JSON: %s", string(startupBytes))
	}

	listenURL, _ := startup["listen_url"].(string)
	resp, err := http.Get(listenURL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// Verify /csc/v2/info advertises public URL and authorizeCheck.
	infoResp, err := http.Post(listenURL+"/csc/v2/info", "application/json", strings.NewReader("{}"))
	if err != nil || infoResp.StatusCode != http.StatusOK {
		t.Fatalf("info failed: err=%v resp=%v", err, infoResp)
	}
	var info cscInfoResponse
	_ = json.NewDecoder(infoResp.Body).Decode(&info)
	infoResp.Body.Close()
	if info.OAuth2 != "https://sign.coolify.example" {
		t.Fatalf("expected oauth2=https://sign.coolify.example, got %q", info.OAuth2)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("clean shutdown error: %v", err)
	}
}

func TestCSCOOBSidetoneFDContractBinary(t *testing.T) {
	dir := t.TempDir()
	const cscTok = "binary-csc-secret-token-0123456789"
	const stTok = "whk_binary_sidetone_secret_0123456789"
	const cbTok = "binary-callback-secret-0123456789"

	writeTemp := func(name, content string) *os.File {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	fCSCTok := writeTemp("csc.tok", cscTok)
	fSTTok := writeTemp("st.tok", stTok)
	fCBTok := writeTemp("cb.tok", cbTok)

	mockST := newMockSidetoneServer(t, stTok)

	cmd := exec.Command(cliBinary(t),
		"--json", "csc", "serve",
		"--allow-non-loopback",
		"--listen", "127.0.0.1:0",
		"--tls=false",
		"--public-url", "https://sign.example.test",
		"--token-fd", "3",
		"--env-profile", "personale",
		"--state-dir", dir,
		"--sidetone-mode", "reply",
		"--sidetone-token-fd", "4",
		"--sidetone-url", mockST.URL(),
		"--sidetone-webhook",
		"--sidetone-callback-secret-fd", "5",
	)
	cmd.Env = append(cleanEnv(), "ARUBA_USERNAME=test-user", "ARUBA_PASSWORD=test-password")
	cmd.ExtraFiles = []*os.File{fCSCTok, fSTTok, fCBTok}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	var ready map[string]any
	if err := json.NewDecoder(stdout).Decode(&ready); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("failed to read startup JSON: %v stderr=%s", err, stderr.String())
	}
	readyJSON, _ := json.Marshal(ready)
	for _, secret := range []string{cscTok, stTok, cbTok} {
		if strings.Contains(string(readyJSON), secret) {
			_ = cmd.Process.Kill()
			t.Fatalf("secret leaked in startup JSON!")
		}
	}

	listenURL, _ := ready["listen_url"].(string)
	if listenURL == "" {
		_ = cmd.Process.Kill()
		t.Fatalf("missing listen_url: %+v", ready)
	}

	// Verify real binary `csc healthcheck` passes against /healthz.
	hcCmd := exec.Command(cliBinary(t), "csc", "healthcheck", "--url", listenURL+"/healthz")
	hcCmd.Env = cleanEnv()
	if out, err := hcCmd.CombinedOutput(); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("binary csc healthcheck failed: %v (%s)", err, string(out))
	}

	// Verify OAuth2 client_credentials works with FD token.
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {cscDefaultOAuthClientID},
		"client_secret": {cscTok},
	}
	tokResp, err := http.PostForm(listenURL+"/oauth2/token", form)
	if err != nil || tokResp.StatusCode != http.StatusOK {
		_ = cmd.Process.Kill()
		t.Fatalf("oauth2/token failed: err=%v resp=%v", err, tokResp)
	}
	var oauth cscOAuthTokenResponse
	_ = json.NewDecoder(tokResp.Body).Decode(&oauth)
	tokResp.Body.Close()
	if oauth.AccessToken == "" {
		_ = cmd.Process.Kill()
		t.Fatalf("empty OAuth2 access token")
	}

	// Verify callback endpoint rejects wrong Bearer token and accepts FD callback secret.
	cbReq, _ := http.NewRequest(http.MethodPost, listenURL+cscOOBCallbackPath, strings.NewReader(`{"eventId":"evt_unknown","status":"approved"}`))
	cbReq.Header.Set("Content-Type", "application/json")
	cbReq.Header.Set("Authorization", "Bearer "+cbTok)
	cbResp, err := http.DefaultClient.Do(cbReq)
	if err != nil || cbResp.StatusCode != http.StatusOK {
		_ = cmd.Process.Kill()
		t.Fatalf("callback with FD secret failed: err=%v resp=%v", err, cbResp)
	}
	cbResp.Body.Close()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("expected clean exit on SIGTERM, got %v (stderr=%s)", err, stderr.String())
	}
	for _, secret := range []string{cscTok, stTok, cbTok} {
		if strings.Contains(stderr.String(), secret) {
			t.Fatalf("secret leaked in binary stderr!")
		}
	}
}

func TestCSCContainerEnvFallbacksZeroShellCMD(t *testing.T) {
	dir := t.TempDir()
	const cscTok = "env-fallback-csc-token-0123456789"
	const stTok = "whk_env_fallback_sidetone_123456"

	t.Setenv("ARUBA_CSC_TOKEN", cscTok)
	t.Setenv("ARUBA_CSC_PUBLIC_URL", "https://sign.ship.example")
	t.Setenv("ARUBA_CSC_ENV_PROFILE", "personale")
	t.Setenv("ARUBA_CSC_SIDETONE_MODE", "reply")
	t.Setenv("ARUBA_CSC_SIDETONE_WEBHOOK", "true")
	t.Setenv("SIDETONE_TOKEN", stTok)
	t.Setenv("ARUBA_USERNAME", "test-user")
	t.Setenv("ARUBA_PASSWORD", "test-password")

	mockST := newMockSidetoneServer(t, stTok)
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	cli := &CLI{JSON: true, Out: outW, Err: &errBuf}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// Exact Dockerfile CMD flags (only listen port and sidetone-url overridden for test).
		err := cli.run(ctx, []string{
			"--json", "csc", "serve",
			"--allow-non-loopback",
			"--listen", "127.0.0.1:0",
			"--tls=false",
			"--token-env", "ARUBA_CSC_TOKEN",
			"--state-dir", dir,
			"--sidetone-url", mockST.URL(),
		})
		outW.Close()
		done <- err
	}()

	var startup map[string]any
	if err := json.NewDecoder(outR).Decode(&startup); err != nil {
		cancel()
		<-done
		t.Fatalf("decode startup JSON: %v (stderr=%s)", err, errBuf.String())
	}
	if startup["url"] != "https://sign.ship.example" || startup["oob_approval"] != "reply" || startup["sidetone_webhook"] != true {
		t.Fatalf("unexpected container env fallback startup: %+v", startup)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown error: %v", err)
	}
}
