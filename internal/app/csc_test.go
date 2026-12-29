package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net"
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

	"github.com/digitorus/pkcs7"
	"github.com/zalando/go-keyring"
)

// cscFakeAruba extends fakeAruba with thread-safe call tracking, OTP capture,
// and controllable per-profile certificates (including expired certs and AIA).
type cscFakeAruba struct {
	t            *testing.T
	mu           sync.Mutex
	certsByUser  map[string]testPKI
	calls        map[string]int
	otps         []string
	failSignCode string // e.g. "0004" -> SOAP KO on signhash
	failHTTPCode int    // e.g. 504 -> HTTP gateway error on signhash
	corruptSig   bool
}

func newCSCFakeAruba(t *testing.T, signer testPKI) *cscFakeAruba {
	t.Helper()
	return &cscFakeAruba{
		t:           t,
		certsByUser: map[string]testPKI{"test-user": signer},
		calls:       map[string]int{},
	}
}

func (f *cscFakeAruba) client() *SOAPClient {
	return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(f.roundtrip)}}
}

func (f *cscFakeAruba) callCount(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[op]
}

func (f *cscFakeAruba) lastOTP() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.otps) == 0 {
		return ""
	}
	return f.otps[len(f.otps)-1]
}

func (f *cscFakeAruba) roundtrip(req *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(req.Body)
	var envelope Element
	if xml.Unmarshal(b, &envelope) != nil {
		f.t.Error("bad SOAP request XML")
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(""))}, nil
	}
	bodies := envelope.find("Body")
	if len(bodies) != 1 || len(bodies[0].Children) != 1 {
		f.t.Error("missing SOAP body operation")
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(""))}, nil
	}
	op := bodies[0].Children[0]
	user := op.value("user")

	f.mu.Lock()
	f.calls[op.XMLName.Local]++
	signer, ok := f.certsByUser[user]
	if !ok {
		signer = f.certsByUser["test-user"]
	}
	failSignCode := f.failSignCode
	failHTTPCode := f.failHTTPCode
	corruptSig := f.corruptSig
	if otp := op.value("otpPwd"); otp != "" && (op.XMLName.Local == "opensession" || op.XMLName.Local == "signhash") {
		f.otps = append(f.otps, otp)
	}
	f.mu.Unlock()

	if failHTTPCode != 0 && op.XMLName.Local == "signhash" {
		return &http.Response{StatusCode: failHTTPCode, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	}

	var result Element
	switch op.XMLName.Local {
	case "listCert":
		result = el("return", "", el("app1", "", el("id", "AS0"), el("value", base64.StdEncoding.EncodeToString(signer.Cert.Raw))), el("status", "OK"))
	case "opensession":
		result = el("return", "CSCSESSION")
	case "closesession":
		result = el("return", "", el("status", "OK"))
	case "signhash":
		if failSignCode != "" {
			result = el("return", "", el("status", "KO"), el("return_code", failSignCode))
			break
		}
		if op.value("hashtype") != "SHA256" {
			f.t.Errorf("unexpected hashtype %q", op.value("hashtype"))
		}
		d, e := decode64(op.value("hash"))
		if e != nil {
			f.t.Errorf("decode hash: %v", e)
			return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		sig, e := rsa.SignPKCS1v15(rand.Reader, signer.Key, crypto.SHA256, d)
		if e != nil {
			f.t.Errorf("rsa sign: %v", e)
			return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		if corruptSig {
			sig[0] ^= 0xff
		}
		result = el("return", "", el("signature", base64.StdEncoding.EncodeToString(sig)), el("status", "OK"))
	default:
		f.t.Errorf("unexpected SOAP op: %s", op.XMLName.Local)
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(""))}, nil
	}

	response, _ := xml.Marshal(el("Envelope", "", el("Body", "", el(op.XMLName.Local+"Response", "", result))))
	h := http.Header{}
	h.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(response)), Header: h}, nil
}

// testPKIWithAIA generates a CA + leaf certificate where the leaf advertises an
// AIA URL so issuerChain resolves the full 2-cert chain via mock fetchFunc.
func testPKIWithAIA(t *testing.T, cn, aiaURL string, expired bool) testPKI {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test CSC Root CA"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := now.Add(-1 * time.Hour)
	notAfter := now.Add(24 * time.Hour)
	if expired {
		notBefore = now.Add(-48 * time.Hour)
		notAfter = now.Add(-24 * time.Hour)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test Org"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 36}},
		BasicConstraintsValid: true,
	}
	if aiaURL != "" {
		leafTmpl.IssuingCertificateURL = []string{aiaURL}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return testPKI{Cert: leafCert, Root: caCert, Key: leafKey, RootKey: caKey}
}

type cscTestEnv struct {
	cli       *CLI
	fake      *cscFakeAruba
	signer    testPKI
	srv       *CSCServer
	httpSrv   *httptest.Server
	token     string
	clock     *time.Time
	clockMu   sync.Mutex
	dir       string
	configPth string
}

func newCSCTestEnv(t *testing.T, modifyCfg func(*CSCServerConfig), extraProfiles func(*Config, *cscFakeAruba)) *cscTestEnv {
	t.Helper()
	dir := t.TempDir()
	keyring.MockInit()
	const aiaURL = "http://ca.example.invalid/root.cer"
	signer := testPKIWithAIA(t, "Mario Rossi", aiaURL, false)

	secret, _ := json.Marshal(Credentials{
		User:     "test-user",
		Password: "test-password",
		OTPURI:   "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=1",
	})
	_ = keyring.Set("aruba-sign", "personale", string(secret))

	cfg := Config{
		SchemaVersion: 1,
		Default:       "personale",
		Profiles: map[string]Profile{
			"personale": {
				Store:     "keychain",
				Key:       "personale",
				Endpoint:  DefaultEndpoint,
				Domain:    "firma",
				OTPPeriod: 1,
			},
			"tsa-pubblica": {
				Store:    "none",
				Endpoint: DefaultEndpoint,
				TSAURL:   "https://tsa.example.invalid/tsr",
			},
		},
	}

	fake := newCSCFakeAruba(t, signer)
	if extraProfiles != nil {
		extraProfiles(&cfg, fake)
	}
	cfgPath := filepath.Join(dir, "profiles.json")
	if err := saveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	cli := &CLI{
		ConfigPath: cfgPath,
		JSON:       true,
		Out:        &bytes.Buffer{},
		Err:        &bytes.Buffer{},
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

	now := time.Now().UTC()
	env := &cscTestEnv{
		cli:       cli,
		fake:      fake,
		signer:    signer,
		token:     "test-static-bearer-token-0123456789abcdef",
		clock:     &now,
		dir:       dir,
		configPth: cfgPath,
	}

	sCfg := CSCServerConfig{
		Token:        env.token,
		OTPMode:      "any",
		SADTTL:       60 * time.Second,
		CertCacheTTL: time.Hour,
		Now: func() time.Time {
			env.clockMu.Lock()
			defer env.clockMu.Unlock()
			return *env.clock
		},
	}
	if modifyCfg != nil {
		modifyCfg(&sCfg)
	}
	srv, err := NewCSCServer(cli, sCfg)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv)
	srv.SetBaseURL(httpSrv.URL)
	t.Cleanup(httpSrv.Close)

	env.srv = srv
	env.httpSrv = httpSrv
	return env
}

func (e *cscTestEnv) advance(d time.Duration) {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	*e.clock = e.clock.Add(d)
}

func (e *cscTestEnv) postJSON(t *testing.T, path, token string, payload any) (*http.Response, []byte) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(http.MethodPost, e.httpSrv.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw
}

func TestValidateLoopbackListen(t *testing.T) {
	for _, good := range []string{"127.0.0.1:8080", "127.0.0.1:0", "127.0.0.42:9999", "[::1]:8443", "localhost:8080"} {
		if _, err := validateLoopbackListen(good); err != nil {
			t.Fatalf("expected loopback %q to pass, got %v", good, err)
		}
	}
	for _, bad := range []string{":8080", "0.0.0.0:8080", "[::]:8080", "192.168.1.5:8080", "10.0.0.1:8080", "example.com:8080", "127.0.0.1", ""} {
		if _, err := validateLoopbackListen(bad); err == nil {
			t.Fatalf("expected non-loopback/invalid %q to fail", bad)
		}
	}
}

func TestCSCAuthAndOAuth2ClientCredentials(t *testing.T) {
	env := newCSCTestEnv(t, nil, nil)

	// /csc/v2/info works unauthenticated; GET returns 405.
	resp, raw := env.postJSON(t, "/csc/v2/info", "", map[string]any{})
	if resp.StatusCode != 200 {
		t.Fatalf("/csc/v2/info status=%d body=%s", resp.StatusCode, raw)
	}
	var info cscInfoResponse
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}
	if info.Specs != "2.0.0.0" || info.OAuth2 != env.httpSrv.URL || info.AsynchronousOperationMode {
		t.Fatalf("unexpected info: %+v", info)
	}
	if len(info.Methods) != 5 || len(info.SignAlgorithms.Algos) == 0 {
		t.Fatalf("missing methods/algos: %+v", info)
	}

	getResp, err := http.Get(env.httpSrv.URL + "/csc/v2/info")
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /csc/v2/info want 405, got %d", getResp.StatusCode)
	}

	// Protected endpoints require Bearer token.
	for _, ep := range []string{"/csc/v2/credentials/list", "/csc/v2/credentials/info", "/csc/v2/credentials/authorize", "/csc/v2/signatures/signHash"} {
		r, b := env.postJSON(t, ep, "", map[string]any{})
		if r.StatusCode != http.StatusUnauthorized || !strings.Contains(r.Header.Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("%s missing auth: status=%d hdr=%q body=%s", ep, r.StatusCode, r.Header.Get("WWW-Authenticate"), b)
		}
		r, _ = env.postJSON(t, ep, "wrong-token", map[string]any{})
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s wrong token: status=%d", ep, r.StatusCode)
		}
	}

	// OAuth2 client_credentials with Basic auth.
	form := url.Values{"grant_type": {"client_credentials"}}
	req, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(cscDefaultOAuthClientID, env.token)
	oResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	oBody, _ := io.ReadAll(oResp.Body)
	oResp.Body.Close()
	if oResp.StatusCode != 200 {
		t.Fatalf("oauth2 basic status=%d body=%s", oResp.StatusCode, oBody)
	}
	var tokResp cscOAuthTokenResponse
	if err := json.Unmarshal(oBody, &tokResp); err != nil || tokResp.AccessToken == "" || tokResp.TokenType != "Bearer" {
		t.Fatalf("bad oauth2 response: %s", oBody)
	}

	// Issued OAuth2 token works on /csc/v2/credentials/list.
	r, b := env.postJSON(t, "/csc/v2/credentials/list", tokResp.AccessToken, map[string]any{})
	if r.StatusCode != 200 {
		t.Fatalf("list with oauth token failed: %d %s", r.StatusCode, b)
	}

	// Expired OAuth2 token is rejected.
	env.advance(2 * time.Hour)
	r, _ = env.postJSON(t, "/csc/v2/credentials/list", tokResp.AccessToken, map[string]any{})
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired oauth token should fail 401, got %d", r.StatusCode)
	}

	// OAuth2 with form client_id/client_secret.
	form2 := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {cscDefaultOAuthClientID},
		"client_secret": {env.token},
	}
	oResp2, err := http.PostForm(env.httpSrv.URL+"/oauth2/token", form2)
	if err != nil {
		t.Fatal(err)
	}
	oResp2.Body.Close()
	if oResp2.StatusCode != 200 {
		t.Fatalf("oauth2 form status=%d", oResp2.StatusCode)
	}

	// Wrong grant_type and wrong client secret.
	badGrant, _ := http.PostForm(env.httpSrv.URL+"/oauth2/token", url.Values{"grant_type": {"password"}})
	badGrant.Body.Close()
	if badGrant.StatusCode != 400 {
		t.Fatalf("bad grant_type want 400, got %d", badGrant.StatusCode)
	}
	badSecret, _ := http.PostForm(env.httpSrv.URL+"/oauth2/token", url.Values{
		"grant_type": {"client_credentials"}, "client_id": {cscDefaultOAuthClientID}, "client_secret": {"nope"},
	})
	badSecret.Body.Close()
	if badSecret.StatusCode != 401 {
		t.Fatalf("bad secret want 401, got %d", badSecret.StatusCode)
	}
}

func TestCSCCertCacheChainAndCredentialsList(t *testing.T) {
	expiredSigner := testPKIWithAIA(t, "Scaduto", "", true)
	env := newCSCTestEnv(t, nil, func(cfg *Config, fake *cscFakeAruba) {
		sec, _ := json.Marshal(Credentials{User: "expired-user", Password: "pw"})
		_ = keyring.Set("aruba-sign", "scaduto", string(sec))
		cfg.Profiles["scaduto"] = Profile{Store: "keychain", Key: "scaduto", Endpoint: DefaultEndpoint, Domain: "firma"}
		fake.certsByUser["expired-user"] = expiredSigner
	})

	// List all signing profiles (TSA store=none excluded).
	r, raw := env.postJSON(t, "/csc/v2/credentials/list", env.token, map[string]any{})
	if r.StatusCode != 200 {
		t.Fatalf("list status=%d body=%s", r.StatusCode, raw)
	}
	var listResp cscCredentialsListResponse
	if err := json.Unmarshal(raw, &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.CredentialIDs) != 2 || listResp.CredentialIDs[0] != "personale" || listResp.CredentialIDs[1] != "scaduto" {
		t.Fatalf("unexpected credentialIDs: %+v", listResp.CredentialIDs)
	}
	if env.fake.callCount("listCert") != 0 {
		t.Fatalf("plain credentials/list should not call listCert, got %d", env.fake.callCount("listCert"))
	}

	// Pagination.
	r, raw = env.postJSON(t, "/csc/v2/credentials/list", env.token, map[string]any{"maxResults": 1})
	var p1 cscCredentialsListResponse
	_ = json.Unmarshal(raw, &p1)
	if len(p1.CredentialIDs) != 1 || p1.CredentialIDs[0] != "personale" || p1.NextPageToken != "1" {
		t.Fatalf("page 1 bad: %+v", p1)
	}
	r, raw = env.postJSON(t, "/csc/v2/credentials/list", env.token, map[string]any{"maxResults": 1, "pageToken": p1.NextPageToken})
	var p2 cscCredentialsListResponse
	_ = json.Unmarshal(raw, &p2)
	if len(p2.CredentialIDs) != 1 || p2.CredentialIDs[0] != "scaduto" || p2.NextPageToken != "" {
		t.Fatalf("page 2 bad: %+v", p2)
	}

	// credentials/info with chain + certInfo + authInfo: resolves [leaf, CA] from AIA without OTP!
	r, raw = env.postJSON(t, "/csc/v2/credentials/info", env.token, map[string]any{
		"credentialID": "personale",
		"certificates": "chain",
		"certInfo":     true,
		"authInfo":     true,
	})
	if r.StatusCode != 200 {
		t.Fatalf("credentials/info status=%d body=%s", r.StatusCode, raw)
	}
	var ci cscCredentialInfoResponse
	if err := json.Unmarshal(raw, &ci); err != nil {
		t.Fatal(err)
	}
	if ci.SCAL != "2" || ci.Key.Len != 2048 || ci.Key.Status != "enabled" || ci.Cert.Status != "valid" || ci.Auth.Mode != "explicit" {
		t.Fatalf("unexpected credential info: %+v", ci)
	}
	if len(ci.Cert.Certificates) != 2 {
		t.Fatalf("expected 2 certs in chain (leaf + CA), got %d", len(ci.Cert.Certificates))
	}
	if !strings.Contains(ci.Cert.SubjectDN, "Mario Rossi") || ci.Cert.SerialNumber == "" || ci.Cert.ValidTo == "" {
		t.Fatalf("missing certInfo metadata: %+v", ci.Cert)
	}
	if env.fake.callCount("listCert") != 1 || env.fake.callCount("opensession") != 0 || env.fake.callCount("signhash") != 0 {
		t.Fatalf("unexpected SOAP calls: %+v", env.fake.calls)
	}

	// Second call hits certificate cache (listCert stays 1).
	r, _ = env.postJSON(t, "/csc/v2/credentials/info", env.token, map[string]any{
		"credentialID": "personale",
		"certificates": "single",
	})
	if r.StatusCode != 200 || env.fake.callCount("listCert") != 1 {
		t.Fatalf("expected cache hit (listCert=1), got status=%d calls=%d", r.StatusCode, env.fake.callCount("listCert"))
	}

	// list with onlyValid=true filters out expired profile and includes credentialInfos.
	r, raw = env.postJSON(t, "/csc/v2/credentials/list", env.token, map[string]any{
		"onlyValid":      true,
		"credentialInfo": true,
		"certificates":   "chain",
	})
	if r.StatusCode != 200 {
		t.Fatalf("onlyValid list failed: %d %s", r.StatusCode, raw)
	}
	var validList cscCredentialsListResponse
	_ = json.Unmarshal(raw, &validList)
	if len(validList.CredentialIDs) != 1 || validList.CredentialIDs[0] != "personale" || len(validList.CredentialInfos) != 1 {
		t.Fatalf("expected only personale, got %+v", validList)
	}

	// Advance clock past cache TTL -> listCert called again.
	env.advance(2 * time.Hour)
	r, _ = env.postJSON(t, "/csc/v2/credentials/info", env.token, map[string]any{"credentialID": "personale"})
	if r.StatusCode != 200 || env.fake.callCount("listCert") != 3 {
		// 1 (personale) + 1 (scaduto during onlyValid) + 1 (personale after TTL) = 3
		t.Fatalf("expected cache refresh (listCert=3), got status=%d calls=%d", r.StatusCode, env.fake.callCount("listCert"))
	}
}

func TestCSCAuthorizeAndSignHashSCAL2AndErrors(t *testing.T) {
	env := newCSCTestEnv(t, nil, nil)

	h1 := sha256.Sum256([]byte("documento-1"))
	h2 := sha256.Sum256([]byte("documento-2"))
	h3 := sha256.Sum256([]byte("documento-3"))
	b1 := base64.StdEncoding.EncodeToString(h1[:])
	b2 := base64.StdEncoding.EncodeToString(h2[:])
	b3 := base64.StdEncoding.EncodeToString(h3[:])

	// 1. Canonical CSC v2 multi-hash authorize + signHash with auto-OTP.
	r, raw := env.postJSON(t, "/csc/v2/credentials/authorize", env.token, map[string]any{
		"credentialID":     "personale",
		"numSignatures":    3,
		"hashes":           []string{b1, b2, b3},
		"hashAlgorithmOID": oidSHA256,
	})
	if r.StatusCode != 200 {
		t.Fatalf("authorize multi-hash failed: %d %s", r.StatusCode, raw)
	}
	var authResp cscAuthorizeResponse
	if err := json.Unmarshal(raw, &authResp); err != nil || authResp.SAD == "" || authResp.ExpiresIn != 60 {
		t.Fatalf("bad authorize response: %s", raw)
	}

	// Hash mismatch MUST fail without calling Aruba.
	r, raw = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
		"credentialID":     "personale",
		"SAD":              authResp.SAD,
		"hashes":           []string{b1, b3, b2}, // swapped order!
		"hashAlgorithmOID": oidSHA256,
		"signAlgo":         oidSHA256WithRSA,
	})
	if r.StatusCode != 400 || env.fake.callCount("signhash") != 0 {
		t.Fatalf("swapped hashes should fail 400 without signing: %d %s calls=%d", r.StatusCode, raw, env.fake.callCount("signhash"))
	}

	// Wrong credentialID MUST fail without calling Aruba.
	r, _ = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
		"credentialID": "altro",
		"SAD":          authResp.SAD,
		"hashes":       []string{b1, b2, b3},
		"signAlgo":     oidSHA256WithRSA,
	})
	if r.StatusCode != 400 || env.fake.callCount("signhash") != 0 {
		t.Fatalf("wrong credentialID should fail 400")
	}

	// Unsupported signAlgo MUST fail without calling Aruba.
	r, _ = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
		"credentialID": "personale",
		"SAD":          authResp.SAD,
		"hashes":       []string{b1, b2, b3},
		"signAlgo":     "1.2.840.113549.1.1.10", // RSASSA-PSS unsupported
	})
	if r.StatusCode != 400 || env.fake.callCount("signhash") != 0 {
		t.Fatalf("unsupported signAlgo should fail 400")
	}

	// Valid multi-hash signHash succeeds: 1 opensession, 3 signhash, 1 closesession.
	r, raw = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
		"credentialID":     "personale",
		"SAD":              authResp.SAD,
		"hashes":           []string{b1, b2, b3},
		"hashAlgorithmOID": oidSHA256,
		"signAlgo":         oidSHA256WithRSA,
		"operationMode":    "S",
	})
	if r.StatusCode != 200 {
		t.Fatalf("signHash multi-hash failed: %d %s", r.StatusCode, raw)
	}
	var signResp cscSignHashResponse
	if err := json.Unmarshal(raw, &signResp); err != nil || len(signResp.Signatures) != 3 {
		t.Fatalf("bad signHash response: %s", raw)
	}
	for i, digest := range [][32]byte{h1, h2, h3} {
		sig, err := base64.StdEncoding.DecodeString(signResp.Signatures[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := rsa.VerifyPKCS1v15(&env.signer.Key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
			t.Fatalf("sig[%d] verification failed: %v", i, err)
		}
	}
	if env.fake.callCount("opensession") != 1 || env.fake.callCount("signhash") != 3 || env.fake.callCount("closesession") != 1 {
		t.Fatalf("unexpected SOAP call counts: %+v", env.fake.calls)
	}

	// 2. Replaying the same SAD MUST fail with 400 and never call Aruba again.
	r, raw = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
		"credentialID": "personale",
		"SAD":          authResp.SAD,
		"hashes":       []string{b1, b2, b3},
		"signAlgo":     oidSHA256WithRSA,
	})
	if r.StatusCode != 400 || !strings.Contains(string(raw), "già utilizzato") || env.fake.callCount("signhash") != 3 {
		t.Fatalf("SAD replay should be rejected: status=%d body=%s calls=%d", r.StatusCode, raw, env.fake.callCount("signhash"))
	}

	// 3. Expired SAD MUST fail.
	r, raw = env.postJSON(t, "/csc/v2/credentials/authorize", env.token, map[string]any{
		"credentialID":  "personale",
		"numSignatures": 1,
		"hash":          []string{b1}, // pyHanko/v1 alias!
		"OTP":           "12345678",
	})
	if r.StatusCode != 200 {
		t.Fatalf("authorize explicit OTP failed: %d %s", r.StatusCode, raw)
	}
	var expAuth cscAuthorizeResponse
	_ = json.Unmarshal(raw, &expAuth)
	env.advance(61 * time.Second)
	r, raw = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
		"credentialID": "personale",
		"SAD":          expAuth.SAD,
		"hash":         []string{b1},
		"hashAlgo":     oidSHA256,
		"signAlgo":     oidRSAEncryption,
	})
	if r.StatusCode != 400 || env.fake.callCount("signhash") != 3 {
		t.Fatalf("expired SAD should fail 400 without signing: status=%d body=%s", r.StatusCode, raw)
	}

	// 4. Explicit OTP via CSC v2 authData reaches ARSS verbatim.
	r, raw = env.postJSON(t, "/csc/v2/credentials/authorize", env.token, map[string]any{
		"credentialID":  "personale",
		"numSignatures": 1,
		"hashes":        []string{b2},
		"authData":      []map[string]string{{"id": "OTP", "value": "87654321"}},
	})
	if r.StatusCode != 200 {
		t.Fatalf("authorize authData failed: %d %s", r.StatusCode, raw)
	}
	var otpAuth cscAuthorizeResponse
	_ = json.Unmarshal(raw, &otpAuth)
	r, raw = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
		"credentialID": "personale",
		"SAD":          otpAuth.SAD,
		"hashes":       []string{b2},
		"signAlgo":     oidRSAEncryption,
	})
	if r.StatusCode != 200 || env.fake.lastOTP() != "87654321" {
		t.Fatalf("explicit OTP signHash failed: status=%d otp=%q body=%s", r.StatusCode, env.fake.lastOTP(), raw)
	}

	// 5. Validation edge cases.
	for name, body := range map[string]map[string]any{
		"numSignatures mismatch": {"credentialID": "personale", "numSignatures": 2, "hashes": []string{b1}},
		"bad hash length":        {"credentialID": "personale", "numSignatures": 1, "hashes": []string{base64.StdEncoding.EncodeToString([]byte("short"))}},
		"unsupported hashAlgo":   {"credentialID": "personale", "numSignatures": 1, "hashes": []string{b1}, "hashAlgorithmOID": "1.3.14.3.2.26"},
		"conflicting hash alias": {"credentialID": "personale", "numSignatures": 1, "hashes": []string{b1}, "hash": []string{b2}},
		"conflicting OTP":        {"credentialID": "personale", "numSignatures": 1, "hashes": []string{b1}, "OTP": "111111", "authData": []map[string]string{{"id": "OTP", "value": "222222"}}},
		"invalid OTP format":     {"credentialID": "personale", "numSignatures": 1, "hashes": []string{b1}, "OTP": "abc"},
	} {
		r, _ = env.postJSON(t, "/csc/v2/credentials/authorize", env.token, body)
		if r.StatusCode != 400 {
			t.Fatalf("%s: expected 400, got %d", name, r.StatusCode)
		}
	}
}

func TestCSCConcurrentSADReplayOnlySignsOnce(t *testing.T) {
	env := newCSCTestEnv(t, nil, nil)
	h := sha256.Sum256([]byte("concurrent-replay-test"))
	hb64 := base64.StdEncoding.EncodeToString(h[:])

	r, raw := env.postJSON(t, "/csc/v2/credentials/authorize", env.token, map[string]any{
		"credentialID":  "personale",
		"numSignatures": 1,
		"hashes":        []string{hb64},
		"OTP":           "12345678",
	})
	if r.StatusCode != 200 {
		t.Fatalf("authorize failed: %d %s", r.StatusCode, raw)
	}
	var authResp cscAuthorizeResponse
	_ = json.Unmarshal(raw, &authResp)

	const workers = 10
	var okCount, errCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, _ := env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
				"credentialID": "personale",
				"SAD":          authResp.SAD,
				"hashes":       []string{hb64},
				"signAlgo":     oidSHA256WithRSA,
			})
			if resp.StatusCode == 200 {
				okCount.Add(1)
			} else if resp.StatusCode == 400 {
				errCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || errCount.Load() != workers-1 || env.fake.callCount("signhash") != 1 {
		t.Fatalf("concurrent replay violated single-use: ok=%d err=%d signhash=%d", okCount.Load(), errCount.Load(), env.fake.callCount("signhash"))
	}
}

func TestCSCOTPModesAndUpstreamFailureNoRetry(t *testing.T) {
	h := sha256.Sum256([]byte("otp-modes"))
	hb64 := base64.StdEncoding.EncodeToString(h[:])

	// explicit mode requires OTP.
	envExp := newCSCTestEnv(t, func(c *CSCServerConfig) { c.OTPMode = "explicit" }, nil)
	r, _ := envExp.postJSON(t, "/csc/v2/credentials/authorize", envExp.token, map[string]any{
		"credentialID": "personale", "numSignatures": 1, "hashes": []string{hb64},
	})
	if r.StatusCode != 400 {
		t.Fatalf("explicit mode without OTP want 400, got %d", r.StatusCode)
	}

	// auto mode rejects explicit OTP and advertises auth.mode=implicit.
	envAuto := newCSCTestEnv(t, func(c *CSCServerConfig) { c.OTPMode = "auto" }, nil)
	r, raw := envAuto.postJSON(t, "/csc/v2/credentials/info", envAuto.token, map[string]any{"credentialID": "personale"})
	var ci cscCredentialInfoResponse
	_ = json.Unmarshal(raw, &ci)
	if ci.Auth.Mode != "implicit" {
		t.Fatalf("auto mode should advertise auth.mode=implicit, got %q", ci.Auth.Mode)
	}
	r, _ = envAuto.postJSON(t, "/csc/v2/credentials/authorize", envAuto.token, map[string]any{
		"credentialID": "personale", "numSignatures": 1, "hashes": []string{hb64}, "OTP": "12345678",
	})
	if r.StatusCode != 400 {
		t.Fatalf("auto mode with explicit OTP want 400, got %d", r.StatusCode)
	}

	// Upstream 504 gateway failure -> 503, SAD stays consumed, no retry!
	envErr := newCSCTestEnv(t, nil, nil)
	envErr.fake.failHTTPCode = 504
	r, raw = envErr.postJSON(t, "/csc/v2/credentials/authorize", envErr.token, map[string]any{
		"credentialID": "personale", "numSignatures": 1, "hashes": []string{hb64}, "OTP": "12345678",
	})
	var authResp cscAuthorizeResponse
	_ = json.Unmarshal(raw, &authResp)
	r, _ = envErr.postJSON(t, "/csc/v2/signatures/signHash", envErr.token, map[string]any{
		"credentialID": "personale", "SAD": authResp.SAD, "hashes": []string{hb64}, "signAlgo": oidSHA256WithRSA,
	})
	if r.StatusCode != http.StatusServiceUnavailable || envErr.fake.callCount("signhash") != 1 {
		t.Fatalf("504 upstream should return 503 without retry: status=%d calls=%d", r.StatusCode, envErr.fake.callCount("signhash"))
	}
	// SAD cannot be reused after an unknown remote outcome.
	envErr.fake.failHTTPCode = 0
	r, _ = envErr.postJSON(t, "/csc/v2/signatures/signHash", envErr.token, map[string]any{
		"credentialID": "personale", "SAD": authResp.SAD, "hashes": []string{hb64}, "signAlgo": oidSHA256WithRSA,
	})
	if r.StatusCode != 400 || envErr.fake.callCount("signhash") != 1 {
		t.Fatalf("SAD must remain consumed after unknown outcome: status=%d calls=%d", r.StatusCode, envErr.fake.callCount("signhash"))
	}
}

func TestCSCEndToEndPAdESViaTLSServe(t *testing.T) {
	dir := t.TempDir()
	keyring.MockInit()
	const aiaURL = "http://ca.example.invalid/root.cer"
	signer := testPKIWithAIA(t, "Giulia Bianchi", aiaURL, false)
	secret, _ := json.Marshal(Credentials{
		User:     "test-user",
		Password: "test-password",
		OTPURI:   "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=1",
	})
	_ = keyring.Set("aruba-sign", "personale", string(secret))
	cfgPath := filepath.Join(dir, "profiles.json")
	if err := saveConfig(cfgPath, Config{
		SchemaVersion: 1,
		Default:       "personale",
		Profiles: map[string]Profile{
			"personale": {Store: "keychain", Key: "personale", Endpoint: DefaultEndpoint, Domain: "firma", OTPPeriod: 1},
		},
	}); err != nil {
		t.Fatal(err)
	}

	fake := newCSCFakeAruba(t, signer)
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	cli := &CLI{
		ConfigPath: cfgPath,
		JSON:       true,
		Out:        outW,
		Err:        &errBuf,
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

	tlsOut := filepath.Join(dir, "csc-tls.pem")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := cli.run(ctx, []string{
			"--config", cfgPath, "--json", "--profile", "personale",
			"csc", "serve",
			"--listen", "127.0.0.1:0",
			"--tls", "--tls-cert-out", tlsOut,
			"--prefetch",
		})
		outW.Close()
		done <- err
	}()

	var startup struct {
		URL     string   `json:"url"`
		Token   string   `json:"token"`
		TLSCert string   `json:"tls_cert"`
		Profiles []string `json:"profiles"`
	}
	if err := json.NewDecoder(outR).Decode(&startup); err != nil {
		t.Fatalf("read startup JSON: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.HasPrefix(startup.URL, "https://127.0.0.1:") || startup.Token == "" || startup.TLSCert != tlsOut {
		t.Fatalf("bad startup: %+v", startup)
	}

	// Build HTTPS client trusting ONLY the exported self-signed TLS cert.
	tlsPEM, err := os.ReadFile(tlsOut)
	if err != nil {
		t.Fatal(err)
	}
	tlsPool := x509.NewCertPool()
	if !tlsPool.AppendCertsFromPEM(tlsPEM) {
		t.Fatal("failed to parse exported TLS cert")
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: tlsPool, MinVersion: tls.VersionTLS12},
		},
	}

	post := func(path string, body any) []byte {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, startup.URL+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+startup.Token)
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("POST %s status=%d body=%s", path, resp.StatusCode, raw)
		}
		return raw
	}

	// 1. Fetch certificate chain via CSC v2.
	var ci cscCredentialInfoResponse
	_ = json.Unmarshal(post("/csc/v2/credentials/info", map[string]any{
		"credentialID": "personale",
		"certificates": "chain",
		"certInfo":     true,
	}), &ci)
	if len(ci.Cert.Certificates) != 2 {
		t.Fatalf("expected 2 certs in chain, got %d", len(ci.Cert.Certificates))
	}
	var chain []*x509.Certificate
	for _, b64 := range ci.Cert.Certificates {
		der, _ := base64.StdEncoding.DecodeString(b64)
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}

	// 2. Prepare a real PAdES PDF locally and assemble detached CMS using CSC signHash!
	prep, err := preparePAdES(testPDF(), nil, holderName(chain[0]), time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	cmsBytes := buildDetachedCMSViaCSC(t, prep.digest, chain, func(attrsDigest []byte) []byte {
		hb64 := base64.StdEncoding.EncodeToString(attrsDigest)
		var auth cscAuthorizeResponse
		_ = json.Unmarshal(post("/csc/v2/credentials/authorize", map[string]any{
			"credentialID":     "personale",
			"numSignatures":    1,
			"hashes":           []string{hb64},
			"hashAlgorithmOID": oidSHA256,
		}), &auth)
		var signed cscSignHashResponse
		_ = json.Unmarshal(post("/csc/v2/signatures/signHash", map[string]any{
			"credentialID":     "personale",
			"SAD":              auth.SAD,
			"hashes":           []string{hb64},
			"hashAlgorithmOID": oidSHA256,
			"signAlgo":         oidSHA256WithRSA,
		}), &signed)
		sig, err := base64.StdEncoding.DecodeString(signed.Signatures[0])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	})
	signedPDF, err := prep.embed(cmsBytes)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Verify the resulting PAdES PDF with aruba-sign's trusted verifier!
	caPool := x509.NewCertPool()
	caPool.AddCert(signer.Root)
	v, err := Verify(context.Background(), signedPDF, VerifyOptions{
		Policy:  "integrity",
		Offline: true,
		Roots:   caPool,
	})
	if err != nil || v.Outcome != "valid" || len(v.Signatures) != 1 {
		t.Fatalf("PAdES verification failed: err=%v report=%+v", err, v)
	}

	// Clean graceful shutdown.
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("csc serve shutdown error: %v", err)
	}
}

func buildDetachedCMSViaCSC(t *testing.T, contentDigest []byte, chain []*x509.Certificate, remoteSign func([]byte) []byte) []byte {
	t.Helper()
	leaf := chain[0]
	ctAttr, err := attr(pkcs7.OIDAttributeContentType, pkcs7.OIDData)
	if err != nil {
		t.Fatal(err)
	}
	mdAttr, err := attr(pkcs7.OIDAttributeMessageDigest, contentDigest)
	if err != nil {
		t.Fatal(err)
	}
	scAttr, err := signingCertAttribute(leaf)
	if err != nil {
		t.Fatal(err)
	}
	attrs := []cmsAttribute{ctAttr, mdAttr, scAttr}
	attrsDER := mustASNSet(attrs)
	attrsDigest := sha256.Sum256(attrsDER)
	sig := remoteSign(attrsDigest[:])

	var rawCerts []byte
	for _, c := range chain {
		rawCerts = append(rawCerts, c.Raw...)
	}
	sd := cmsSigned{
		Version:      1,
		Digests:      []pkix.AlgorithmIdentifier{{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}},
		Content:      cmsContent{Type: pkcs7.OIDData},
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: rawCerts},
		Signers: []cmsSigner{{
			Version:   1,
			Issuer:    issuerSerial{Issuer: asn1.RawValue{FullBytes: leaf.RawIssuer}, Serial: leaf.SerialNumber},
			Digest:    pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256},
			Signed:    attrs,
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSA},
			Signature: sig,
		}},
	}
	out, err := encodeCMS(sd)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCSCCLIContractBinary(t *testing.T) {
	// Non-loopback bind rejected with exit 2 and JSON error envelope.
	jsonError(t, runCLI(t, nil, nil, "csc", "serve", "--listen", "0.0.0.0:8080", "--json"), 2)
	jsonError(t, runCLI(t, nil, nil, "csc", "serve", "--listen", ":8080", "--json"), 2)
	jsonError(t, runCLI(t, nil, nil, "csc", "serve", "--otp-mode", "bogus", "--json"), 2)
	jsonError(t, runCLI(t, nil, nil, "csc", "serve", "--token-fd", "2", "--json"), 2)
	jsonError(t, runCLI(t, nil, nil, "csc", "serve", "--sad-ttl", "1s", "--json"), 2)
	jsonError(t, runCLI(t, nil, nil, "csc", "serve", "--tls-cert", "only.pem", "--json"), 2)

	// Start real compiled binary with --token-fd and a valid profile, verify it
	// binds loopback, responds on /csc/v2/info, does NOT echo the token, and
	// exits 0 cleanly on SIGTERM.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "profiles.json")
	if err := saveConfig(cfgPath, Config{
		SchemaVersion: 1,
		Default:       "p1",
		Profiles: map[string]Profile{
			"p1": {Store: "1password", Account: "a", Vault: "v", Item: "i", Endpoint: DefaultEndpoint},
		},
	}); err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(dir, "token")
	const providedToken = "secret-fd-token-never-echoed-999999"
	if err := os.WriteFile(tokFile, []byte(providedToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tf, err := os.Open(tokFile)
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()

	cmd := exec.Command(cliBinary(t), "--config", cfgPath, "--json", "csc", "serve", "--listen", "127.0.0.1:0", "--token-fd", "3")
	cmd.Env = cleanEnv()
	cmd.ExtraFiles = []*os.File{tf}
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
	if _, leaked := ready["token"]; leaked {
		t.Fatalf("token passed via --token-fd MUST NOT be echoed: %+v", ready)
	}
	baseURL, _ := ready["url"].(string)
	if !strings.HasPrefix(baseURL, "https://127.0.0.1:") {
		t.Fatalf("expected HTTPS by default, got url: %q", baseURL)
	}
	caPath, _ := ready["tls_ca_cert"].(string)
	if caPath == "" || ready["tls_cert"] != caPath {
		t.Fatalf("expected tls_ca_cert matching tls_cert, got %+v", ready)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read exported CA %q: %v", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse default CA PEM")
	}
	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}

	// Verify /csc/v2/credentials/list accepts the FD token over default HTTPS.
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/csc/v2/credentials/list", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+providedToken)
	resp, err := tlsClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("list with FD token want 200, got %d", resp.StatusCode)
	}

	// Graceful shutdown on SIGTERM.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("expected clean exit 0 on SIGTERM, got %v (stderr=%s)", err, stderr.String())
	}
	if strings.Contains(stderr.String(), providedToken) {
		t.Fatalf("token leaked to stderr: %s", stderr.String())
	}
}

func TestCSCOnlyProfileAndTOTPWindowProtection(t *testing.T) {
	otherSigner := testPKIWithAIA(t, "Altro Utente", "", false)
	env := newCSCTestEnv(t, func(c *CSCServerConfig) {
		c.OnlyProfile = "personale"
	}, func(cfg *Config, fake *cscFakeAruba) {
		sec, _ := json.Marshal(Credentials{User: "other-user", Password: "pw"})
		_ = keyring.Set("aruba-sign", "ufficio", string(sec))
		cfg.Profiles["ufficio"] = Profile{Store: "keychain", Key: "ufficio", Endpoint: DefaultEndpoint, Domain: "firma"}
		fake.certsByUser["other-user"] = otherSigner
	})

	// Only "personale" is exposed.
	r, raw := env.postJSON(t, "/csc/v2/credentials/list", env.token, map[string]any{})
	var list cscCredentialsListResponse
	_ = json.Unmarshal(raw, &list)
	if r.StatusCode != 200 || len(list.CredentialIDs) != 1 || list.CredentialIDs[0] != "personale" {
		t.Fatalf("expected only personale, got status=%d %+v", r.StatusCode, list)
	}
	r, _ = env.postJSON(t, "/csc/v2/credentials/info", env.token, map[string]any{"credentialID": "ufficio"})
	if r.StatusCode != 400 {
		t.Fatalf("non-exposed profile must be rejected 400, got %d", r.StatusCode)
	}

	// Two consecutive auto-OTP signHash calls (1s TOTP period in test) must use
	// distinct OTP codes so Aruba never returns error 0004.
	signOnce := func(msg string) string {
		h := sha256.Sum256([]byte(msg))
		hb64 := base64.StdEncoding.EncodeToString(h[:])
		r, raw := env.postJSON(t, "/csc/v2/credentials/authorize", env.token, map[string]any{
			"credentialID": "personale", "numSignatures": 1, "hashes": []string{hb64},
		})
		if r.StatusCode != 200 {
			t.Fatalf("authorize %s failed: %d %s", msg, r.StatusCode, raw)
		}
		var a cscAuthorizeResponse
		_ = json.Unmarshal(raw, &a)
		r, raw = env.postJSON(t, "/csc/v2/signatures/signHash", env.token, map[string]any{
			"credentialID": "personale", "SAD": a.SAD, "hashes": []string{hb64}, "signAlgo": oidSHA256WithRSA,
		})
		if r.StatusCode != 200 {
			t.Fatalf("signHash %s failed: %d %s", msg, r.StatusCode, raw)
		}
		return env.fake.lastOTP()
	}
	otp1 := signOnce("doc-a")
	otp2 := signOnce("doc-b")
	if otp1 == "" || otp2 == "" || otp1 == otp2 {
		t.Fatalf("expected distinct TOTP windows for consecutive calls, got otp1=%q otp2=%q", otp1, otp2)
	}
}

func TestGenerateEphemeralLoopbackTLSCAAndLeaf(t *testing.T) {
	tlsCert, caPEM, err := generateEphemeralLoopbackTLS()
	if err != nil {
		t.Fatalf("generateEphemeralLoopbackTLS: %v", err)
	}
	if len(tlsCert.Certificate) != 1 {
		t.Fatalf("expected 1 leaf cert in tlsCert, got %d", len(tlsCert.Certificate))
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if !leaf.BasicConstraintsValid || leaf.IsCA {
		t.Fatalf("leaf must have BasicConstraints CA:FALSE for rustls-webpki, got valid=%v isCA=%v", leaf.BasicConstraintsValid, leaf.IsCA)
	}
	if leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Fatalf("leaf must not have keyCertSign")
	}

	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("invalid CA PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	if !ca.BasicConstraintsValid || !ca.IsCA {
		t.Fatalf("exported cert must be CA:TRUE, got valid=%v isCA=%v", ca.BasicConstraintsValid, ca.IsCA)
	}
	if bytes.Equal(leaf.Raw, ca.Raw) {
		t.Fatalf("leaf and CA must be distinct certificates")
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, host := range []string{"127.0.0.1", "::1", "localhost"} {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:   host,
			Roots:     roots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("leaf failed verification for %s: %v", host, err)
		}
	}
}

func TestListenLoopbackAutoFallback(t *testing.T) {
	// Occupy two synthetic primary candidates and verify fallback to the next
	// candidate, then to an ephemeral free port.
	busy1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy1.Close()

	busy2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy2.Close()

	// Free port probe: bind and release immediately to have a second-slot candidate.
	freeProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freeAddr := freeProbe.Addr().String()
	freeProbe.Close()

	ln, err := listenLoopbackWithCandidates("", false, []string{busy1.Addr().String(), freeAddr, "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("fallback to free second candidate failed: %v", err)
	}
	gotAddr := ln.Addr().String()
	ln.Close()
	if gotAddr != freeAddr {
		t.Fatalf("expected second candidate %s, got %s", freeAddr, gotAddr)
	}

	ln2, err := listenLoopbackWithCandidates("", false, []string{busy1.Addr().String(), busy2.Addr().String(), "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("fallback to random port failed: %v", err)
	}
	if ln2.Addr().String() == busy1.Addr().String() || ln2.Addr().String() == busy2.Addr().String() {
		ln2.Close()
		t.Fatalf("unexpected busy addr %s", ln2.Addr().String())
	}
	ln2.Close()

	// Explicit busy address must NOT silently fall back.
	if ln3, err := listenLoopbackWithCandidates(busy1.Addr().String(), true, []string{"127.0.0.1:0"}); err == nil {
		ln3.Close()
		t.Fatal("explicit busy listen address must fail")
	}
}
