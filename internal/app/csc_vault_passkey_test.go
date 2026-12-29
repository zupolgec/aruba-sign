package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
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

// --- Minimal CBOR encoder for synthetic WebAuthn attestationObject tests ---

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{(major << 5) | byte(n)}
	case n <= 0xff:
		return []byte{(major << 5) | 24, byte(n)}
	case n <= 0xffff:
		var b [3]byte
		b[0] = (major << 5) | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b[:]
	default:
		var b [5]byte
		b[0] = (major << 5) | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b[:]
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte {
	return append(cborHead(2, uint64(len(b))), b...)
}

func cborText(s string) []byte {
	return append(cborHead(3, uint64(len(s))), []byte(s)...)
}

func buildTestAttestationObject(t *testing.T, rpID string, credID []byte, coseKeyCBOR []byte) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(0x45) // UP | UV | AT
	authData.Write([]byte{0, 0, 0, 1})
	authData.Write(make([]byte, 16)) // aaguid
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData.Write(idLen[:])
	authData.Write(credID)
	authData.Write(coseKeyCBOR)

	var att bytes.Buffer
	att.Write(cborHead(5, 3)) // map(3)
	att.Write(cborText("fmt"))
	att.Write(cborText("none"))
	att.Write(cborText("attStmt"))
	att.Write(cborHead(5, 0)) // empty map
	att.Write(cborText("authData"))
	att.Write(cborBytes(authData.Bytes()))
	return att.Bytes()
}

func encodeCOSEEC2(pub *ecdsa.PublicKey) []byte {
	pad32 := func(i *big.Int) []byte {
		out := make([]byte, 32)
		b := i.Bytes()
		copy(out[32-len(b):], b)
		return out
	}
	var buf bytes.Buffer
	buf.Write(cborHead(5, 5))
	buf.Write(cborInt(1))
	buf.Write(cborInt(2)) // EC2
	buf.Write(cborInt(3))
	buf.Write(cborInt(coseAlgES256))
	buf.Write(cborInt(-1))
	buf.Write(cborInt(1)) // P-256
	buf.Write(cborInt(-2))
	buf.Write(cborBytes(pad32(pub.X)))
	buf.Write(cborInt(-3))
	buf.Write(cborBytes(pad32(pub.Y)))
	return buf.Bytes()
}

func encodeCOSERSA(pub *rsa.PublicKey) []byte {
	var buf bytes.Buffer
	buf.Write(cborHead(5, 4))
	buf.Write(cborInt(1))
	buf.Write(cborInt(3)) // RSA
	buf.Write(cborInt(3))
	buf.Write(cborInt(coseAlgRS256))
	buf.Write(cborInt(-1))
	buf.Write(cborBytes(pub.N.Bytes()))
	buf.Write(cborInt(-2))
	buf.Write(cborBytes(big.NewInt(int64(pub.E)).Bytes()))
	return buf.Bytes()
}

func signWebAuthnAssertionECDSA(t *testing.T, key *ecdsa.PrivateKey, origin, rpID, challenge string, flags byte) (cdB64u, adB64u, sigB64u string) {
	t.Helper()
	cdJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    origin,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = flags
	cdHash := sha256.Sum256(cdJSON)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(cdJSON),
		base64.RawURLEncoding.EncodeToString(authData),
		base64.RawURLEncoding.EncodeToString(sig)
}

func TestWebAuthnAssertionVerifyECDSAAndRSA(t *testing.T) {
	const (
		origin    = "https://aruba-csc.example.test"
		rpID      = "aruba-csc.example.test"
		challenge = "test-challenge-token-1234567890"
	)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSPKI, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := signWebAuthnAssertionECDSA(t, ecKey, origin, rpID, challenge, 0x05)
	if err := verifyWebAuthnAssertion(origin, challenge, ecSPKI, cd, ad, sig); err != nil {
		t.Fatalf("expected valid ECDSA assertion, got %v", err)
	}
	// Wrong origin
	if err := verifyWebAuthnAssertion("https://evil.example.test", challenge, ecSPKI, cd, ad, sig); err == nil {
		t.Fatal("expected wrong origin to fail")
	}
	// Wrong challenge
	if err := verifyWebAuthnAssertion(origin, "other-challenge", ecSPKI, cd, ad, sig); err == nil {
		t.Fatal("expected wrong challenge to fail")
	}
	// Missing UV flag (only UP 0x01)
	cdNoUV, adNoUV, sigNoUV := signWebAuthnAssertionECDSA(t, ecKey, origin, rpID, challenge, 0x01)
	if err := verifyWebAuthnAssertion(origin, challenge, ecSPKI, cdNoUV, adNoUV, sigNoUV); err == nil {
		t.Fatal("expected assertion without UV flag to fail")
	}
	// Tampered signature
	sigBytes, _ := base64.RawURLEncoding.DecodeString(sig)
	sigBytes[len(sigBytes)-1] ^= 0xff
	if err := verifyWebAuthnAssertion(origin, challenge, ecSPKI, cd, ad, base64.RawURLEncoding.EncodeToString(sigBytes)); err == nil {
		t.Fatal("expected tampered signature to fail")
	}

	// RSA-2048 RS256 verification
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSPKI, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cdJSON, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = 0x05
	cdHash := sha256.Sum256(cdJSON)
	digest := sha256.Sum256(append(append([]byte(nil), authData...), cdHash[:]...))
	rsaSig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyWebAuthnAssertion(
		origin, challenge, rsaSPKI,
		base64.RawURLEncoding.EncodeToString(cdJSON),
		base64.RawURLEncoding.EncodeToString(authData),
		base64.RawURLEncoding.EncodeToString(rsaSig),
	); err != nil {
		t.Fatalf("expected valid RSA assertion, got %v", err)
	}
}

func TestParseSPKIFromAttestationObjectCBOR(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wantECSPKI, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	ecAtt := buildTestAttestationObject(t, "aruba-csc.example.test", []byte("cred-ec-12345678"), encodeCOSEEC2(&ecKey.PublicKey))
	gotSPKI, alg, err := extractPasskeySPKI("", base64.RawURLEncoding.EncodeToString(ecAtt))
	if err != nil {
		t.Fatalf("extractPasskeySPKI EC2: %v", err)
	}
	if alg != coseAlgES256 || !bytes.Equal(gotSPKI, wantECSPKI) {
		t.Fatalf("EC2 SPKI mismatch: alg=%d gotLen=%d wantLen=%d", alg, len(gotSPKI), len(wantECSPKI))
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wantRSASPKI, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	rsaAtt := buildTestAttestationObject(t, "aruba-csc.example.test", []byte("cred-rsa-12345678"), encodeCOSERSA(&rsaKey.PublicKey))
	gotRSASPKI, rsaAlg, err := extractPasskeySPKI("", base64.RawURLEncoding.EncodeToString(rsaAtt))
	if err != nil {
		t.Fatalf("extractPasskeySPKI RSA: %v", err)
	}
	if rsaAlg != coseAlgRS256 || !bytes.Equal(gotRSASPKI, wantRSASPKI) {
		t.Fatalf("RSA SPKI mismatch: alg=%d gotLen=%d wantLen=%d", rsaAlg, len(gotRSASPKI), len(wantRSASPKI))
	}
}

func TestCSCSignerPortalPasskeyLoginAndSelfService(t *testing.T) {
	dir := t.TempDir()
	const (
		origin     = "https://aruba-csc.example.test"
		rpID       = "aruba-csc.example.test"
		masterKey  = "vault-master-key-portal-test-0123456789"
		adminToken = "admin-bearer-portal-test-0123456789"
		stToken    = "whk_portal_test_sidetone_0123456789"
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
		BaseURL:              origin,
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
		t.Fatal(err)
	}

	// GET / serves Signer Portal HTML with strict CSP; unknown paths stay 404.
	rootRec := httptest.NewRecorder()
	srv.ServeHTTP(rootRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rootRec.Code != http.StatusOK || !strings.Contains(rootRec.Body.String(), `data-page="signer"`) || !strings.Contains(rootRec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("unexpected GET / response: code=%d csp=%q", rootRec.Code, rootRec.Header().Get("Content-Security-Policy"))
	}
	nfRec := httptest.NewRecorder()
	srv.ServeHTTP(nfRec, httptest.NewRequest(http.MethodGet, "/does-not-exist", nil))
	if nfRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route, got %d", nfRec.Code)
	}
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/me/api/profile", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /me/api/profile, got %d", unauthRec.Code)
	}

	// Enroll Alice with CBOR attestationObject (testing fallback extraction + non-persistence of AttestationObject).
	aliceECKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	alicePK := fakeEncryptedPasskey(t, "pk_alice_login_01", "Alice 1Password")
	aliceAtt := buildTestAttestationObject(t, rpID, []byte(alicePK.ID), encodeCOSEEC2(&aliceECKey.PublicKey))
	alicePK.AttestationObject = base64.RawURLEncoding.EncodeToString(aliceAtt)

	invAlice := cscPostJSON(t, srv, "/admin/api/invites", adminToken, map[string]any{"label": "Alice"})
	var invA struct{ InviteToken string `json:"invite_token"` }
	_ = json.Unmarshal(invAlice.Body.Bytes(), &invA)
	enrollA := cscPostJSON(t, srv, "/enroll/"+invA.InviteToken+"/complete", "", map[string]any{
		"aruba_username": "alice.rossi",
		"aruba_password": "alice-password",
		"display_name":   "Alice Rossi",
		"passkey":        alicePK,
	})
	if enrollA.Code != http.StatusOK {
		t.Fatalf("enroll Alice failed: %d %s", enrollA.Code, enrollA.Body.String())
	}
	storedAlice, _ := vs.GetUser("alice.rossi")
	if len(storedAlice.Passkeys) != 1 || storedAlice.Passkeys[0].PublicKeySPKI == "" || storedAlice.Passkeys[0].AttestationObject != "" {
		t.Fatalf("expected extracted SPKI and cleared AttestationObject, got %+v", storedAlice.Passkeys)
	}

	// Alice Passkey WebAuthn login flow: /me/auth/begin -> signed assertion -> /me/auth/finish.
	beginRec := cscPostJSON(t, srv, "/me/auth/begin", "", map[string]any{})
	if beginRec.Code != http.StatusOK {
		t.Fatalf("begin failed: %d %s", beginRec.Code, beginRec.Body.String())
	}
	var beginResp struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rp_id"`
	}
	_ = json.Unmarshal(beginRec.Body.Bytes(), &beginResp)
	if beginResp.Challenge == "" || beginResp.RPID != rpID {
		t.Fatalf("unexpected begin response: %+v", beginResp)
	}

	cd, ad, sig := signWebAuthnAssertionECDSA(t, aliceECKey, origin, rpID, beginResp.Challenge, 0x05)
	finishPayload := map[string]any{
		"challenge":          beginResp.Challenge,
		"credential_id":      alicePK.ID,
		"client_data_json":   cd,
		"authenticator_data": ad,
		"signature":          sig,
	}
	finishRec := cscPostJSON(t, srv, "/me/auth/finish", "", finishPayload)
	if finishRec.Code != http.StatusOK {
		t.Fatalf("finish failed: %d %s", finishRec.Code, finishRec.Body.String())
	}
	var sessResp struct {
		SessionToken string `json:"session_token"`
		CredentialID string `json:"credential_id"`
	}
	_ = json.Unmarshal(finishRec.Body.Bytes(), &sessResp)
	if sessResp.SessionToken == "" || sessResp.CredentialID != "alice.rossi" {
		t.Fatalf("unexpected session response: %+v", sessResp)
	}
	// Replay of the same challenge must fail.
	replayFinish := cscPostJSON(t, srv, "/me/auth/finish", "", finishPayload)
	if replayFinish.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on challenge replay, got %d", replayFinish.Code)
	}

	// GET /me/api/profile returns Alice's summary + cached public cert + can_login=true.
	profReq := httptest.NewRequest(http.MethodGet, "/me/api/profile", nil)
	profReq.Header.Set("Authorization", "Bearer "+sessResp.SessionToken)
	profRec := httptest.NewRecorder()
	srv.ServeHTTP(profRec, profReq)
	if profRec.Code != http.StatusOK {
		t.Fatalf("profile failed: %d %s", profRec.Code, profRec.Body.String())
	}
	var profResp struct {
		User        VaultUserSummary `json:"user"`
		Certificate map[string]any   `json:"certificate"`
		CSCURL      string           `json:"csc_url"`
	}
	_ = json.Unmarshal(profRec.Body.Bytes(), &profResp)
	if profResp.User.CredentialID != "alice.rossi" || !profResp.User.ZeroKnowledgePassword || !profResp.User.Passkeys[0].CanLogin || profResp.Certificate["subject"] == "" {
		t.Fatalf("unexpected profile payload: %+v", profResp)
	}

	// Mint a new Darkline token from the Signer Portal, verify it works on CSC, then revoke it.
	mintRec := cscPostJSON(t, srv, "/me/api/tokens", sessResp.SessionToken, map[string]any{"label": "Darkline iPad"})
	if mintRec.Code != http.StatusOK {
		t.Fatalf("mint token failed: %d %s", mintRec.Code, mintRec.Body.String())
	}
	var minted struct {
		Token       VaultTokenPublic `json:"token"`
		BearerToken string           `json:"bearer_token"`
	}
	_ = json.Unmarshal(mintRec.Body.Bytes(), &minted)
	listOK := cscPostJSON(t, srv, "/csc/v2/credentials/list", minted.BearerToken, map[string]any{})
	if listOK.Code != http.StatusOK {
		t.Fatalf("minted Darkline token failed on CSC: %d", listOK.Code)
	}
	delTokReq := httptest.NewRequest(http.MethodDelete, "/me/api/tokens/"+minted.Token.ID, nil)
	delTokReq.Header.Set("Authorization", "Bearer "+sessResp.SessionToken)
	delTokRec := httptest.NewRecorder()
	srv.ServeHTTP(delTokRec, delTokReq)
	if delTokRec.Code != http.StatusOK {
		t.Fatalf("revoke token failed: %d %s", delTokRec.Code, delTokRec.Body.String())
	}
	listRevoked := cscPostJSON(t, srv, "/csc/v2/credentials/list", minted.BearerToken, map[string]any{})
	if listRevoked.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d", listRevoked.Code)
	}

	// Update Sidetone devices & send test push notification.
	patchReq := httptest.NewRequest(http.MethodPatch, "/me/api/sidetone", strings.NewReader(`{"sidetone_device_ids":["dev_alice_1"]}`))
	patchReq.Header.Set("Content-Type", "application/json")
	patchReq.Header.Set("Authorization", "Bearer "+sessResp.SessionToken)
	patchRec := httptest.NewRecorder()
	srv.ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch sidetone failed: %d %s", patchRec.Code, patchRec.Body.String())
	}
	testPushRec := cscPostJSON(t, srv, "/me/api/sidetone/test", sessResp.SessionToken, map[string]any{})
	if testPushRec.Code != http.StatusOK {
		t.Fatalf("sidetone test failed: %d %s", testPushRec.Code, testPushRec.Body.String())
	}
	if mockST.last() == nil || !strings.Contains(mockST.last().Body, "alice.rossi") {
		t.Fatalf("expected test notification to be dispatched to mock Sidetone, got %+v", mockST.last())
	}

	// Logout revokes session token.
	logoutRec := cscPostJSON(t, srv, "/me/auth/logout", sessResp.SessionToken, nil)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", logoutRec.Code)
	}
	afterLogout := httptest.NewRequest(http.MethodGet, "/me/api/profile", nil)
	afterLogout.Header.Set("Authorization", "Bearer "+sessResp.SessionToken)
	afterLogoutRec := httptest.NewRecorder()
	srv.ServeHTTP(afterLogoutRec, afterLogout)
	if afterLogoutRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", afterLogoutRec.Code)
	}

	// Legacy Passkey migration path (Bob enrolled without PublicKeySPKI):
	// login via /me/auth/token -> add login-capable Passkey via /me/api/passkeys -> login via Passkey!
	invBob := cscPostJSON(t, srv, "/admin/api/invites", adminToken, map[string]any{"label": "Bob"})
	var invB struct{ InviteToken string `json:"invite_token"` }
	_ = json.Unmarshal(invBob.Body.Bytes(), &invB)
	bobLegacyPK := fakeEncryptedPasskey(t, "pk_bob_legacy_01", "Bob Legacy")
	enrollB := cscPostJSON(t, srv, "/enroll/"+invB.InviteToken+"/complete", "", map[string]any{
		"aruba_username": "bob.verdi",
		"aruba_password": "bob-password",
		"passkey":        bobLegacyPK,
	})
	var bobRes struct{ BearerToken string `json:"bearer_token"` }
	_ = json.Unmarshal(enrollB.Body.Bytes(), &bobRes)

	// Darkline Bearer tokens MUST NOT grant portal access (/me/auth/token is disabled).
	tokLoginRec := cscPostJSON(t, srv, "/me/auth/token", "", map[string]any{"bearer_token": bobRes.BearerToken})
	if tokLoginRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on disabled /me/auth/token, got %d: %s", tokLoginRec.Code, tokLoginRec.Body.String())
	}

	// Legacy Passkey returns 401 on /me/auth/finish.
	beginB := cscPostJSON(t, srv, "/me/auth/begin", "", map[string]any{})
	var beginBResp struct{ Challenge string `json:"challenge"` }
	_ = json.Unmarshal(beginB.Body.Bytes(), &beginBResp)
	legacyFinish := cscPostJSON(t, srv, "/me/auth/finish", "", map[string]any{
		"challenge":          beginBResp.Challenge,
		"credential_id":      bobLegacyPK.ID,
		"client_data_json":   "e30",
		"authenticator_data": "AAAA",
		"signature":          "AAAA",
	})
	if legacyFinish.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for legacy passkey without SPKI, got %d: %s", legacyFinish.Code, legacyFinish.Body.String())
	}

	// Bob adds a login-capable Passkey via an admin add-passkey invite, then logs in with Passkey and adds another from /me/api/passkeys.
	invBobPK := cscPostJSON(t, srv, "/admin/api/invites", adminToken, map[string]any{"target_credential_id": "bob.verdi"})
	var invBPK struct{ InviteToken string `json:"invite_token"` }
	_ = json.Unmarshal(invBobPK.Body.Bytes(), &invBPK)

	bobECKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bobSPKI, _ := x509.MarshalPKIXPublicKey(&bobECKey.PublicKey)
	bobNewPK := fakeEncryptedPasskey(t, "pk_bob_login_02", "Bob New Passkey")
	bobNewPK.PublicKeySPKI = base64.RawURLEncoding.EncodeToString(bobSPKI)

	addViaInv := cscPostJSON(t, srv, "/enroll/"+invBPK.InviteToken+"/complete", "", map[string]any{"passkey": bobNewPK})
	if addViaInv.Code != http.StatusOK {
		t.Fatalf("add passkey via invite failed: %d %s", addViaInv.Code, addViaInv.Body.String())
	}

	// Now Bob can log in directly with his new Passkey and add a third Passkey self-service!
	beginB2 := cscPostJSON(t, srv, "/me/auth/begin", "", map[string]any{"credential_id": "bob.verdi"})
	var beginB2Resp struct {
		Challenge        string   `json:"challenge"`
		AllowCredentials []string `json:"allow_credentials"`
	}
	_ = json.Unmarshal(beginB2.Body.Bytes(), &beginB2Resp)
	if len(beginB2Resp.AllowCredentials) != 1 || beginB2Resp.AllowCredentials[0] != bobNewPK.ID {
		t.Fatalf("expected only login-capable passkey in allow_credentials, got %v", beginB2Resp.AllowCredentials)
	}
	cdB, adB, sigB := signWebAuthnAssertionECDSA(t, bobECKey, origin, rpID, beginB2Resp.Challenge, 0x05)
	finishB2 := cscPostJSON(t, srv, "/me/auth/finish", "", map[string]any{
		"challenge":          beginB2Resp.Challenge,
		"credential_id":      bobNewPK.ID,
		"client_data_json":   cdB,
		"authenticator_data": adB,
		"signature":          sigB,
	})
	if finishB2.Code != http.StatusOK {
		t.Fatalf("Bob Passkey login after upgrade failed: %d %s", finishB2.Code, finishB2.Body.String())
	}
	var bobSess struct{ SessionToken string `json:"session_token"` }
	_ = json.Unmarshal(finishB2.Body.Bytes(), &bobSess)

	bobThirdPK := fakeEncryptedPasskey(t, "pk_bob_login_03", "Bob Backup Passkey")
	bobThirdPK.PublicKeySPKI = base64.RawURLEncoding.EncodeToString(bobSPKI)
	addPKRec := cscPostJSON(t, srv, "/me/api/passkeys", bobSess.SessionToken, map[string]any{"passkey": bobThirdPK})
	if addPKRec.Code != http.StatusOK {
		t.Fatalf("self-service add passkey failed: %d %s", addPKRec.Code, addPKRec.Body.String())
	}
}

func TestCSCOAuth2PKCEAndTwoTierPasskeys(t *testing.T) {
	dir := t.TempDir()
	const (
		origin     = "https://aruba-csc.example.test"
		rpID       = "aruba-csc.example.test"
		masterKey  = "vault-master-key-oauth-pkce-0123456789"
		adminToken = "admin-bearer-oauth-pkce-0123456789"
		stToken    = "whk_oauth_pkce_sidetone_0123456789"
		clientID   = "aruba-sign"
		redirect   = "http://127.0.0.1:54321/callback"
	)

	aliceSigner := testPKIWithAIA(t, "Alice Rossi", "http://ca.example.invalid/alice.cer", false)
	fake := newCSCFakeAruba(t, aliceSigner)
	fake.certsByUser["alice.rossi"] = aliceSigner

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
		BaseURL:              origin,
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
		t.Fatal(err)
	}

	// 1. /csc/v2/info advertises oauth2code when vault is enabled.
	infoRec := cscPostJSON(t, srv, "/csc/v2/info", "", map[string]any{})
	if infoRec.Code != http.StatusOK {
		t.Fatalf("info failed: %d %s", infoRec.Code, infoRec.Body.String())
	}
	var infoResp cscInfoResponse
	_ = json.Unmarshal(infoRec.Body.Bytes(), &infoResp)
	hasOAuth2Code := false
	for _, a := range infoResp.AuthType {
		if a == "oauth2code" {
			hasOAuth2Code = true
		}
	}
	if !hasOAuth2Code {
		t.Fatalf("expected oauth2code in /csc/v2/info authType, got %v", infoResp.AuthType)
	}

	// 2. Enroll Alice with an owner (signer) Passkey omitting Role to verify backward compatibility.
	aliceECKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aliceSPKI, _ := x509.MarshalPKIXPublicKey(&aliceECKey.PublicKey)
	alicePK := fakeEncryptedPasskey(t, "pk_alice_owner_01", "Alice Owner")
	alicePK.PublicKeySPKI = base64.RawURLEncoding.EncodeToString(aliceSPKI)

	invAlice := cscPostJSON(t, srv, "/admin/api/invites", adminToken, map[string]any{"label": "Alice"})
	var invA struct{ InviteToken string `json:"invite_token"` }
	_ = json.Unmarshal(invAlice.Body.Bytes(), &invA)
	enrollA := cscPostJSON(t, srv, "/enroll/"+invA.InviteToken+"/complete", "", map[string]any{
		"aruba_username": "alice.rossi",
		"aruba_password": "alice-password",
		"display_name":   "Alice Rossi",
		"passkey":        alicePK,
	})
	if enrollA.Code != http.StatusOK {
		t.Fatalf("enroll Alice failed: %d %s", enrollA.Code, enrollA.Body.String())
	}
	// Verify empty Role defaults to signer (backward compatible with existing vault.json).
	legacyCheck := VaultPasskey{ID: "legacy_pk", PRFSalt: alicePK.PRFSalt, EncryptedOTP: alicePK.EncryptedOTP, PublicKeySPKI: alicePK.PublicKeySPKI}
	if legacyCheck.EffectiveRole() != PasskeyRoleSigner || !legacyCheck.CanSign() || !legacyCheck.CanLoginPortal() || !legacyCheck.CanLoginOAuth() {
		t.Fatalf("expected empty-role passkey with PRF+SPKI to be full signer")
	}

	// 3. Alice logs into / with her signer Passkey and creates a delegate client invite.
	beginOwner := cscPostJSON(t, srv, "/me/auth/begin", "", map[string]any{"credential_id": "alice.rossi"})
	var beginOResp struct{ Challenge string `json:"challenge"` }
	_ = json.Unmarshal(beginOwner.Body.Bytes(), &beginOResp)
	cdO, adO, sigO := signWebAuthnAssertionECDSA(t, aliceECKey, origin, rpID, beginOResp.Challenge, 0x05)
	finishOwner := cscPostJSON(t, srv, "/me/auth/finish", "", map[string]any{
		"challenge":          beginOResp.Challenge,
		"credential_id":      alicePK.ID,
		"client_data_json":   cdO,
		"authenticator_data": adO,
		"signature":          sigO,
	})
	if finishOwner.Code != http.StatusOK {
		t.Fatalf("owner login failed: %d %s", finishOwner.Code, finishOwner.Body.String())
	}
	var aliceSess struct{ SessionToken string `json:"session_token"` }
	_ = json.Unmarshal(finishOwner.Body.Bytes(), &aliceSess)

	// Also verify Alice can add a client Passkey directly from / without Aruba password/OTP.
	directClientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	directClientSPKI, _ := x509.MarshalPKIXPublicKey(&directClientKey.PublicKey)
	directClientPK := VaultPasskey{
		ID:            "pk_alice_direct_client",
		Label:         "Alice MacBook",
		Role:          PasskeyRoleClient,
		PublicKeySPKI: base64.RawURLEncoding.EncodeToString(directClientSPKI),
	}
	directRec := cscPostJSON(t, srv, "/me/api/passkeys", aliceSess.SessionToken, map[string]any{"passkey": directClientPK})
	if directRec.Code != http.StatusOK {
		t.Fatalf("direct client passkey add failed: %d %s", directRec.Code, directRec.Body.String())
	}

	// Create delegate invite via POST /me/api/client-invites.
	cliInvRec := cscPostJSON(t, srv, "/me/api/client-invites", aliceSess.SessionToken, map[string]any{"label": "Segreteria Darkline"})
	if cliInvRec.Code != http.StatusOK {
		t.Fatalf("create client invite failed: %d %s", cliInvRec.Code, cliInvRec.Body.String())
	}
	var cliInv struct {
		InviteToken string `json:"invite_token"`
		EnrollURL   string `json:"enroll_url"`
	}
	_ = json.Unmarshal(cliInvRec.Body.Bytes(), &cliInv)

	infoInvReq := httptest.NewRequest(http.MethodGet, "/enroll/"+cliInv.InviteToken+"/info", nil)
	infoInvRec := httptest.NewRecorder()
	srv.ServeHTTP(infoInvRec, infoInvReq)
	if infoInvRec.Code != http.StatusOK || !strings.Contains(infoInvRec.Body.String(), `"add_client_passkey"`) {
		t.Fatalf("unexpected client invite info: %d %s", infoInvRec.Code, infoInvRec.Body.String())
	}

	delegateECKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	delegateSPKI, _ := x509.MarshalPKIXPublicKey(&delegateECKey.PublicKey)
	delegatePK := VaultPasskey{
		ID:            "pk_delegate_client_01",
		Label:         "Segreteria Darkline",
		PublicKeySPKI: base64.RawURLEncoding.EncodeToString(delegateSPKI),
		// Deliberately attach PRF data to verify server strips it on client invites!
		PRFSalt:      alicePK.PRFSalt,
		EncryptedOTP: alicePK.EncryptedOTP,
	}
	enrDelRec := cscPostJSON(t, srv, "/enroll/"+cliInv.InviteToken+"/complete", "", map[string]any{"passkey": delegatePK})
	if enrDelRec.Code != http.StatusOK {
		t.Fatalf("delegate passkey enroll failed: %d %s", enrDelRec.Code, enrDelRec.Body.String())
	}
	storedAlice, _ := vs.GetUser("alice.rossi")
	var storedDelegate *VaultPasskey
	for i := range storedAlice.Passkeys {
		if storedAlice.Passkeys[i].ID == delegatePK.ID {
			storedDelegate = &storedAlice.Passkeys[i]
		}
	}
	if storedDelegate == nil || storedDelegate.Role != PasskeyRoleClient || storedDelegate.PRFSalt != "" || storedDelegate.EncryptedOTP != "" {
		t.Fatalf("expected stripped client passkey, got %+v", storedDelegate)
	}

	// 4. Strict 2-tier separation: delegate Passkey CANNOT log into / (403).
	beginDelPortal := cscPostJSON(t, srv, "/me/auth/begin", "", map[string]any{"credential_id": "alice.rossi"})
	var bdp struct {
		Challenge        string   `json:"challenge"`
		AllowCredentials []string `json:"allow_credentials"`
	}
	_ = json.Unmarshal(beginDelPortal.Body.Bytes(), &bdp)
	if len(bdp.AllowCredentials) != 1 || bdp.AllowCredentials[0] != alicePK.ID {
		t.Fatalf("expected only owner signer passkey in /me/auth/begin allow_credentials, got %v", bdp.AllowCredentials)
	}
	cdDP, adDP, sigDP := signWebAuthnAssertionECDSA(t, delegateECKey, origin, rpID, bdp.Challenge, 0x05)
	finishDelPortal := cscPostJSON(t, srv, "/me/auth/finish", "", map[string]any{
		"challenge":          bdp.Challenge,
		"credential_id":      delegatePK.ID,
		"client_data_json":   cdDP,
		"authenticator_data": adDP,
		"signature":          sigDP,
	})
	if finishDelPortal.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when delegate passkey logs into /, got %d: %s", finishDelPortal.Code, finishDelPortal.Body.String())
	}

	// 5. OAuth2 PKCE authorize rejects non-loopback redirect_uri (zero open-redirect risk).
	verifierBytes := make([]byte, 32)
	_, _ = rand.Read(verifierBytes)
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	chSum := sha256.Sum256([]byte(verifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(chSum[:])
	const state = "csrf-state-xyz-123"

	badRedir := httptest.NewRecorder()
	srv.ServeHTTP(badRedir, httptest.NewRequest(http.MethodGet, "/oauth2/authorize?response_type=code&client_id="+clientID+"&redirect_uri="+url.QueryEscape("https://evil.example/cb")+"&code_challenge="+codeChallenge+"&code_challenge_method=S256&state="+state, nil))
	if badRedir.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting non-loopback redirect_uri, got %d", badRedir.Code)
	}

	// Valid GET /oauth2/authorize serves HTML with strict CSP.
	authPageURL := "/oauth2/authorize?response_type=code&client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape(redirect) +
		"&scope=service&code_challenge=" + url.QueryEscape(codeChallenge) +
		"&code_challenge_method=S256&state=" + url.QueryEscape(state)
	authPageRec := httptest.NewRecorder()
	srv.ServeHTTP(authPageRec, httptest.NewRequest(http.MethodGet, authPageURL, nil))
	if authPageRec.Code != http.StatusOK || !strings.Contains(authPageRec.Body.String(), `data-page="oauth_authorize"`) || !strings.Contains(authPageRec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("unexpected GET /oauth2/authorize: code=%d csp=%q", authPageRec.Code, authPageRec.Header().Get("Content-Security-Policy"))
	}

	// Delegate authorizes Darkline via OAuth2 PKCE + Passkey.
	oaBegin := cscPostJSON(t, srv, "/oauth2/authorize/begin", "", map[string]any{"credential_id": "alice.rossi"})
	var oab struct {
		Challenge        string   `json:"challenge"`
		AllowCredentials []string `json:"allow_credentials"`
	}
	_ = json.Unmarshal(oaBegin.Body.Bytes(), &oab)
	if len(oab.AllowCredentials) != 3 {
		t.Fatalf("expected all 3 login-capable passkeys (1 signer + 2 client) in OAuth2 allow_credentials, got %v", oab.AllowCredentials)
	}
	cdOA, adOA, sigOA := signWebAuthnAssertionECDSA(t, delegateECKey, origin, rpID, oab.Challenge, 0x05)
	oaFinish := cscPostJSON(t, srv, "/oauth2/authorize/finish", "", map[string]any{
		"challenge":             oab.Challenge,
		"credential_id":         delegatePK.ID,
		"client_data_json":      cdOA,
		"authenticator_data":    adOA,
		"signature":             sigOA,
		"client_id":             clientID,
		"redirect_uri":          redirect,
		"code_challenge":        codeChallenge,
		"code_challenge_method": "S256",
		"state":                 state,
		"scope":                 "service",
	})
	if oaFinish.Code != http.StatusOK {
		t.Fatalf("oauth2/authorize/finish failed: %d %s", oaFinish.Code, oaFinish.Body.String())
	}
	var oaf struct {
		RedirectURL  string `json:"redirect_url"`
		CredentialID string `json:"credential_id"`
		PasskeyRole  string `json:"passkey_role"`
	}
	_ = json.Unmarshal(oaFinish.Body.Bytes(), &oaf)
	redirParsed, err := url.Parse(oaf.RedirectURL)
	if err != nil || redirParsed.Query().Get("state") != state || redirParsed.Query().Get("code") == "" || oaf.PasskeyRole != PasskeyRoleClient {
		t.Fatalf("unexpected oauth2 redirect_url/meta: %+v", oaf)
	}
	code := redirParsed.Query().Get("code")

	postForm := func(values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Wrong PKCE verifier MUST fail.
	badVerifier := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	badTokRec := postForm(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"redirect_uri":  {redirect},
		"code_verifier": {badVerifier},
	})
	if badTokRec.Code != http.StatusBadRequest || !strings.Contains(badTokRec.Body.String(), "invalid_grant") {
		t.Fatalf("expected 400 invalid_grant on wrong PKCE verifier, got %d: %s", badTokRec.Code, badTokRec.Body.String())
	}

	// Because code is single-use and consumed on first exchange attempt, run a fresh authorize for the valid exchange + replay test.
	oaBegin2 := cscPostJSON(t, srv, "/oauth2/authorize/begin", "", map[string]any{})
	var oab2 struct{ Challenge string `json:"challenge"` }
	_ = json.Unmarshal(oaBegin2.Body.Bytes(), &oab2)
	cdOA2, adOA2, sigOA2 := signWebAuthnAssertionECDSA(t, delegateECKey, origin, rpID, oab2.Challenge, 0x05)
	oaFinish2 := cscPostJSON(t, srv, "/oauth2/authorize/finish", "", map[string]any{
		"challenge":             oab2.Challenge,
		"credential_id":         delegatePK.ID,
		"client_data_json":      cdOA2,
		"authenticator_data":    adOA2,
		"signature":             sigOA2,
		"client_id":             clientID,
		"redirect_uri":          redirect,
		"code_challenge":        codeChallenge,
		"code_challenge_method": "S256",
		"state":                 state,
		"scope":                 "service",
	})
	var oaf2 struct{ RedirectURL string `json:"redirect_url"` }
	_ = json.Unmarshal(oaFinish2.Body.Bytes(), &oaf2)
	rp2, _ := url.Parse(oaf2.RedirectURL)
	code2 := rp2.Query().Get("code")

	tokRec := postForm(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"client_id":     {clientID},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	})
	if tokRec.Code != http.StatusOK {
		t.Fatalf("oauth2/token authorization_code failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp cscOAuthTokenResponse
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	if tokResp.AccessToken == "" || tokResp.RefreshToken == "" {
		t.Fatalf("expected access_token and refresh_token, got %+v", tokResp)
	}

	// Replay of the same code MUST fail.
	replayTok := postForm(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"client_id":     {clientID},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	})
	if replayTok.Code != http.StatusBadRequest || !strings.Contains(replayTok.Body.String(), "invalid_grant") {
		t.Fatalf("expected 400 invalid_grant on code replay, got %d: %s", replayTok.Code, replayTok.Body.String())
	}

	// Delegate access token can list Alice's credential and start OOB authorize,
	// while /oob/<tx>/data exposes ONLY Alice's signer Passkey (never client Passkeys!).
	listDel := cscPostJSON(t, srv, "/csc/v2/credentials/list", tokResp.AccessToken, map[string]any{})
	if listDel.Code != http.StatusOK || !strings.Contains(listDel.Body.String(), `"alice.rossi"`) {
		t.Fatalf("delegate credentials/list failed: %d %s", listDel.Code, listDel.Body.String())
	}
	digest := sha256.Sum256([]byte("fattura-delegata.pdf"))
	authDel := cscPostJSON(t, srv, "/csc/v2/credentials/authorize", tokResp.AccessToken, map[string]any{
		"credentialID":     "alice.rossi",
		"numSignatures":    1,
		"hashes":           []string{base64.StdEncoding.EncodeToString(digest[:])},
		"hashAlgorithmOID": oidSHA256,
		"description":      "fattura-delegata.pdf",
	})
	if authDel.Code != http.StatusAccepted {
		t.Fatalf("delegate authorize expected 202, got %d: %s", authDel.Code, authDel.Body.String())
	}
	ev := mockST.last()
	txPath := strings.TrimPrefix(ev.URL, origin)
	oobReq := httptest.NewRequest(http.MethodGet, txPath+"/data", nil)
	oobRec := httptest.NewRecorder()
	srv.ServeHTTP(oobRec, oobReq)
	var oobData struct {
		Passkeys []VaultPasskey `json:"passkeys"`
	}
	_ = json.Unmarshal(oobRec.Body.Bytes(), &oobData)
	if len(oobData.Passkeys) != 1 || oobData.Passkeys[0].ID != alicePK.ID {
		t.Fatalf("expected /oob/data to expose ONLY owner signer passkey, got %+v", oobData.Passkeys)
	}

	// Refresh token rotation.
	refRec := postForm(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {tokResp.RefreshToken},
	})
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh_token failed: %d %s", refRec.Code, refRec.Body.String())
	}
	var refResp cscOAuthTokenResponse
	_ = json.Unmarshal(refRec.Body.Bytes(), &refResp)
	if refResp.AccessToken == "" || refResp.RefreshToken == "" || refResp.RefreshToken == tokResp.RefreshToken {
		t.Fatalf("expected rotated refresh_token and new access_token, got %+v", refResp)
	}
	oldRefRec := postForm(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {tokResp.RefreshToken},
	})
	if oldRefRec.Code != http.StatusBadRequest {
		t.Fatalf("expected old rotated refresh_token to fail, got %d", oldRefRec.Code)
	}

	// Instant revocation: Alice deletes the delegate's client Passkey ->
	// BOTH active access_token AND rotated refresh_token stop working immediately!
	delPKReq := httptest.NewRequest(http.MethodDelete, "/me/api/passkeys/"+delegatePK.ID, nil)
	delPKReq.Header.Set("Authorization", "Bearer "+aliceSess.SessionToken)
	delPKRec := httptest.NewRecorder()
	srv.ServeHTTP(delPKRec, delPKReq)
	if delPKRec.Code != http.StatusOK {
		t.Fatalf("revoke delegate passkey failed: %d %s", delPKRec.Code, delPKRec.Body.String())
	}
	revokedList := cscPostJSON(t, srv, "/csc/v2/credentials/list", refResp.AccessToken, map[string]any{})
	if revokedList.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on access_token after passkey removal, got %d", revokedList.Code)
	}
	revokedRef := postForm(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refResp.RefreshToken},
	})
	if revokedRef.Code != http.StatusBadRequest || !strings.Contains(revokedRef.Body.String(), "invalid_grant") {
		t.Fatalf("expected 400 invalid_grant on refresh_token after passkey removal, got %d: %s", revokedRef.Code, revokedRef.Body.String())
	}
}
