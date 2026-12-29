package app

import (
	"context"
	"crypto"
	"crypto/rand"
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
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeEncryptedPasskey(t *testing.T, id, label string) VaultPasskey {
	t.Helper()
	salt := make([]byte, 32)
	blob := make([]byte, 64)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(blob)
	return VaultPasskey{
		ID:           id,
		Label:        label,
		PRFSalt:      base64.RawURLEncoding.EncodeToString(salt),
		EncryptedOTP: base64.RawURLEncoding.EncodeToString(blob),
	}
}

func TestVaultStoreEncryptionAndReload(t *testing.T) {
	dir := t.TempDir()
	const masterKey = "vault-master-secret-key-0123456789abcdef"

	vs, err := NewVaultStore(dir, masterKey, nil)
	if err != nil {
		t.Fatalf("NewVaultStore: %v", err)
	}
	invTok, _, err := vs.CreateInvite("", "Alice", 15*time.Minute)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	rawTok, summary, err := vs.CompleteNewUserEnrollment(invTok, VaultUser{
		CredentialID:  "alice.rossi",
		DisplayName:   "Alice Rossi",
		ArubaUsername: "alice.rossi",
		ArubaPassword: "super-secret-aruba-password",
		Passkeys:      []VaultPasskey{fakeEncryptedPasskey(t, "pk_alice_12345678", "iPhone")},
	}, "Darkline Mac")
	if err != nil {
		t.Fatalf("CompleteNewUserEnrollment: %v", err)
	}
	if rawTok == "" || summary.CredentialID != "alice.rossi" || len(summary.Passkeys) != 1 {
		t.Fatalf("unexpected enrollment summary: %+v", summary)
	}

	// On-disk vault.json MUST be encrypted (no plaintext username/password/token).
	rawDisk, err := os.ReadFile(filepath.Join(dir, vaultFileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"alice.rossi", "super-secret-aruba-password", rawTok} {
		if strings.Contains(string(rawDisk), needle) {
			t.Fatalf("plaintext secret %q leaked into encrypted vault.json", needle)
		}
	}

	// Wrong master key must fail decryption.
	if _, err := NewVaultStore(dir, "wrong-master-key-0123456789abcdef", nil); err == nil {
		t.Fatal("expected wrong vault key to fail decryption")
	}

	// Reload with correct master key recovers user & scoped token validation.
	reloaded, err := NewVaultStore(dir, masterKey, nil)
	if err != nil {
		t.Fatalf("reload vault: %v", err)
	}
	credID, ok := reloaded.ValidateUserBearer(rawTok)
	if !ok || credID != "alice.rossi" {
		t.Fatalf("expected reloaded token to validate for alice.rossi, got ok=%v cred=%q", ok, credID)
	}
}

func TestCSCMultiUserVaultIsolationAndPasskeyPRFOOB(t *testing.T) {
	dir := t.TempDir()
	const (
		masterKey  = "vault-master-key-for-e2e-test-0123456789"
		adminToken = "admin-bearer-secret-token-0123456789"
		stToken    = "whk_vault_default_sidetone_0123456789"
	)

	aliceSigner := testPKIWithAIA(t, "Alice Rossi", "http://ca.example.invalid/alice.cer", false)
	bobSigner := testPKIWithAIA(t, "Bob Verdi", "http://ca.example.invalid/bob.cer", false)
	fake := newCSCFakeAruba(t, aliceSigner)
	fake.certsByUser["alice.rossi"] = aliceSigner
	fake.certsByUser["bob.verdi"] = bobSigner

	mockST := newMockSidetoneServer(t, stToken)
	stClient, err := NewSidetoneClient(SidetoneConfig{
		BaseURL: mockST.URL(),
		Token:   stToken,
		Mode:    OOBModeReply,
		Title:   "Aruba Sign",
	})
	if err != nil {
		t.Fatal(err)
	}

	vs, err := NewVaultStore(dir, masterKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	cli := &CLI{
		Out: io.Discard,
		Err: io.Discard,
		clientFactory: func(string) (*SOAPClient, error) {
			return fake.client(), nil
		},
		revocationFetch: func(_ context.Context, _ string, _ string, _ []byte, _ string) ([]byte, error) {
			return nil, fmt.Errorf("offline")
		},
	}

	srv, err := NewCSCServer(cli, CSCServerConfig{
		BaseURL:              "https://aruba-csc.example.test",
		Vault:                vs,
		AdminToken:           adminToken,
		StateDir:             dir,
		Approver:             stClient,
		SidetoneBaseURL:      mockST.URL(),
		SidetoneTitle:        "Aruba Sign",
		ApprovalTimeout:      180 * time.Second,
		ApprovalPollInterval: time.Second,
	})
	if err != nil {
		t.Fatalf("NewCSCServer: %v", err)
	}

	// Admin API rejects missing/wrong token.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/users", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated admin API, got %d", rec.Code)
	}

	// Helper to enroll a signer via /admin/api/invites -> /enroll/{invite}/complete.
	enrollUser := func(username, pass string, pk VaultPasskey) string {
		invRec := cscPostJSON(t, srv, "/admin/api/invites", adminToken, map[string]any{"label": username})
		if invRec.Code != http.StatusOK {
			t.Fatalf("create invite failed: %d %s", invRec.Code, invRec.Body.String())
		}
		var inv struct {
			InviteToken string `json:"invite_token"`
			EnrollURL   string `json:"enroll_url"`
		}
		_ = json.Unmarshal(invRec.Body.Bytes(), &inv)
		if !strings.HasPrefix(inv.EnrollURL, "https://aruba-csc.example.test/enroll/") {
			t.Fatalf("unexpected enroll_url: %q", inv.EnrollURL)
		}

		// Plaintext otpauth:// inside passkey.encrypted_otp MUST be rejected!
		badPK := pk
		badPK.EncryptedOTP = base64.RawURLEncoding.EncodeToString([]byte("otpauth://totp/Aruba?secret=JBSWY3DPEHPK3PXP&digits=8&algorithm=SHA256"))
		badRec := cscPostJSON(t, srv, "/enroll/"+inv.InviteToken+"/complete", "", map[string]any{
			"aruba_username": username,
			"aruba_password": pass,
			"passkey":        badPK,
		})
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting plaintext otpauth in passkey blob, got %d", badRec.Code)
		}

		okRec := cscPostJSON(t, srv, "/enroll/"+inv.InviteToken+"/complete", "", map[string]any{
			"aruba_username": username,
			"aruba_password": pass,
			"display_name":   username,
			"passkey":        pk,
		})
		if okRec.Code != http.StatusOK {
			t.Fatalf("enroll %s failed: %d %s", username, okRec.Code, okRec.Body.String())
		}
		var res struct {
			BearerToken  string `json:"bearer_token"`
			CredentialID string `json:"credential_id"`
		}
		_ = json.Unmarshal(okRec.Body.Bytes(), &res)
		if res.BearerToken == "" || res.CredentialID != username {
			t.Fatalf("unexpected enroll result: %+v", res)
		}
		// Replay of consumed invite must fail.
		replayRec := cscPostJSON(t, srv, "/enroll/"+inv.InviteToken+"/complete", "", map[string]any{
			"aruba_username": username,
			"aruba_password": pass,
		})
		if replayRec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on invite replay, got %d", replayRec.Code)
		}
		return res.BearerToken
	}

	aliceTok := enrollUser("alice.rossi", "alice-pw", fakeEncryptedPasskey(t, "pk_alice_cred_01", "Alice iPhone"))
	bobTok := enrollUser("bob.verdi", "bob-pw", fakeEncryptedPasskey(t, "pk_bob_cred_01", "Bob iPhone"))

	// Zero-knowledge assertion: Passkey-enrolled users store NO Aruba password on
	// the server (only the public X.509 certificate cached during enrollment).
	aliceRec, ok := vs.GetUser("alice.rossi")
	if !ok || aliceRec.ArubaPassword != "" || aliceRec.CachedCertDER == "" {
		t.Fatalf("expected zero-knowledge password (empty) and cached public cert, got pw=%q certLen=%d", aliceRec.ArubaPassword, len(aliceRec.CachedCertDER))
	}
	listCertCallsAfterEnroll := fake.callCount("listCert")

	// Multi-user isolation: Alice sees ONLY alice.rossi in credentials/list and gets 403 on bob.verdi.
	listRec := cscPostJSON(t, srv, "/csc/v2/credentials/list", aliceTok, map[string]any{})
	if listRec.Code != http.StatusOK {
		t.Fatalf("alice list failed: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp cscCredentialsListResponse
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	if len(listResp.CredentialIDs) != 1 || listResp.CredentialIDs[0] != "alice.rossi" {
		t.Fatalf("expected Alice to see only alice.rossi, got %v", listResp.CredentialIDs)
	}
	crossRec := cscPostJSON(t, srv, "/csc/v2/credentials/info", aliceTok, map[string]any{"credentialID": "bob.verdi"})
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Alice accesses Bob's credential, got %d", crossRec.Code)
	}

	// OAuth2 client_credentials scoped per user.
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"alice.rossi"},
		"client_secret": {aliceTok},
	}
	oauthReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	oauthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	oauthRec := httptest.NewRecorder()
	srv.ServeHTTP(oauthRec, oauthReq)
	if oauthRec.Code != http.StatusOK {
		t.Fatalf("alice oauth2/token failed: %d %s", oauthRec.Code, oauthRec.Body.String())
	}
	var oauthResp cscOAuthTokenResponse
	_ = json.Unmarshal(oauthRec.Body.Bytes(), &oauthResp)

	// Full Passkey PRF OOB flow for Alice using her scoped OAuth2 Bearer token!
	digest := sha256.Sum256([]byte("contratto-alice.pdf"))
	h := base64.StdEncoding.EncodeToString(digest[:])

	authRec := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", oauthResp.AccessToken, map[string]any{
		"credentialID":     "alice.rossi",
		"numSignatures":    1,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
		"description":      "Contratto Alice.pdf",
	})
	if authRec.Code != http.StatusAccepted {
		t.Fatalf("authorize expected 202, got %d: %s", authRec.Code, authRec.Body.String())
	}
	var pending cscAuthorizePendingResponse
	_ = json.Unmarshal(authRec.Body.Bytes(), &pending)

	// Bob MUST NOT be able to check Alice's handle!
	bobCheck := cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", bobTok, map[string]any{"handle": pending.Handle})
	if bobCheck.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Bob polls Alice's handle, got %d", bobCheck.Code)
	}

	// Sidetone notification carries the /oob/<txToken> URL!
	ev := mockST.last()
	if ev == nil || !strings.HasPrefix(ev.URL, "https://aruba-csc.example.test/oob/") {
		t.Fatalf("expected Sidetone push URL pointing to /oob/<tx>, got %+v", ev)
	}
	txPath := strings.TrimPrefix(ev.URL, "https://aruba-csc.example.test")

	// GET /oob/<tx> serves HTML with strict CSP.
	htmlRec := httptest.NewRecorder()
	srv.ServeHTTP(htmlRec, httptest.NewRequest(http.MethodGet, txPath, nil))
	if htmlRec.Code != http.StatusOK || !strings.Contains(htmlRec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("unexpected /oob HTML response: code=%d csp=%q", htmlRec.Code, htmlRec.Header().Get("Content-Security-Policy"))
	}

	// GET /oob/<tx>/data returns Alice's Passkey metadata & opaque encrypted blob.
	dataRec := httptest.NewRecorder()
	srv.ServeHTTP(dataRec, httptest.NewRequest(http.MethodGet, txPath+"/data", nil))
	if dataRec.Code != http.StatusOK {
		t.Fatalf("/oob/data status=%d body=%s", dataRec.Code, dataRec.Body.String())
	}
	var oobData struct {
		CredentialID  string         `json:"credential_id"`
		Description   string         `json:"description"`
		NeedsPassword bool           `json:"needs_password"`
		Passkeys      []VaultPasskey `json:"passkeys"`
	}
	_ = json.Unmarshal(dataRec.Body.Bytes(), &oobData)
	if oobData.CredentialID != "alice.rossi" || oobData.Description != "Contratto Alice.pdf" || !oobData.NeedsPassword || len(oobData.Passkeys) != 1 {
		t.Fatalf("unexpected /oob/data: %+v", oobData)
	}
	// credentials/list + credentials/info + authorize must NOT call ARSS listCert (uses cached public cert, no password needed).
	if fake.callCount("listCert") != listCertCallsAfterEnroll {
		t.Fatalf("expected zero extra listCert calls after enrollment, got %d vs %d", fake.callCount("listCert"), listCertCallsAfterEnroll)
	}

	// Browser decrypts Passkey PRF blob locally, computes 8-digit TOTP, and POSTs ephemeral OTP + password!
	approveRec := cscPostJSON(t, srv, txPath+"/approve", "", map[string]any{"otp": "55443322", "password": "alice-pw"})
	if approveRec.Code != http.StatusOK {
		t.Fatalf("/oob/approve failed: %d %s", approveRec.Code, approveRec.Body.String())
	}

	// Darkline polls authorizeCheck -> receives 200 OK with SCAL2 SAD!
	checkRec := cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", oauthResp.AccessToken, map[string]any{"handle": pending.Handle})
	if checkRec.Code != http.StatusOK {
		t.Fatalf("authorizeCheck after Passkey approval failed: %d %s", checkRec.Code, checkRec.Body.String())
	}
	var sadResp cscAuthorizeResponse
	_ = json.Unmarshal(checkRec.Body.Bytes(), &sadResp)

	// Darkline calls signHash -> mock ARSS signs with Alice's key using OTP 55443322!
	signRec := cscPostJSON(t, srv, "/csc/v2/signatures/signHash", oauthResp.AccessToken, map[string]any{
		"credentialID":     "alice.rossi",
		"SAD":              sadResp.SAD,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
		"signAlgo":         oidSHA256WithRSA,
	})
	if signRec.Code != http.StatusOK {
		t.Fatalf("signHash failed: %d %s", signRec.Code, signRec.Body.String())
	}
	var sigResp cscSignHashResponse
	_ = json.Unmarshal(signRec.Body.Bytes(), &sigResp)
	rawSig, _ := base64.StdEncoding.DecodeString(sigResp.Signatures[0])
	if err := rsa.VerifyPKCS1v15(&aliceSigner.Key.PublicKey, crypto.SHA256, digest[:], rawSig); err != nil {
		t.Fatalf("signature verify failed: %v", err)
	}
	if fake.lastOTP() != "55443322" {
		t.Fatalf("expected ARSS OTP 55443322, got %q", fake.lastOTP())
	}

	// Test /oob/<tx>/deny rejects authorizeCheck with 403 access_denied.
	authRec2 := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", aliceTok, map[string]any{
		"credentialID":     "alice.rossi",
		"numSignatures":    1,
		"hashes":           []string{h},
		"hashAlgorithmOID": oidSHA256,
	})
	var p2 cscAuthorizePendingResponse
	_ = json.Unmarshal(authRec2.Body.Bytes(), &p2)
	ev2 := mockST.last()
	txPath2 := strings.TrimPrefix(ev2.URL, "https://aruba-csc.example.test")

	denyRec := cscPostJSON(t, srv, txPath2+"/deny", "", nil)
	if denyRec.Code != http.StatusOK {
		t.Fatalf("/oob/deny failed: %d", denyRec.Code)
	}
	checkRec2 := cscPostJSON(t, srv, "/csc/v2/credentials/authorizeCheck", aliceTok, map[string]any{"handle": p2.Handle})
	if checkRec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 access_denied after /oob/deny, got %d: %s", checkRec2.Code, checkRec2.Body.String())
	}
}
