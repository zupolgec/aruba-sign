package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

type fakeAruba struct {
	t                 *testing.T
	signer            testPKI
	extraCerts        []*x509.Certificate
	extraCRLs         [][]byte
	tsa               TSAClient
	noTimestamp       bool
	calls             map[string]int
	requests          [][]byte
	signCalls, failAt int
	truncateAt        int // sign call whose response breaks after the server got it
	gatewayErrorAt    int // sign call answered 504 by a gateway after forwarding
	gatewayStatus     int // status for gatewayErrorAt, 504 when zero
	serverOffset      time.Duration
	cmsDefect         string // pkcs7signhash defect mode
}

func (f *fakeAruba) client() *SOAPClient {
	return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(f.roundtrip)}}
}
func (f *fakeAruba) roundtrip(req *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(req.Body)
	f.requests = append(f.requests, bytes.Clone(b))
	var envelope Element
	if xml.Unmarshal(b, &envelope) != nil {
		f.t.Fatal("bad request XML")
	}
	bodies := envelope.find("Body")
	if len(bodies) != 1 || len(bodies[0].Children) != 1 {
		f.t.Fatal("missing operation")
	}
	op := bodies[0].Children[0]
	f.calls[op.XMLName.Local]++
	var result Element
	switch op.XMLName.Local {
	case "listCert":
		result = el("return", "", el("app1", "", el("id", "AS0"), el("value", base64.StdEncoding.EncodeToString(f.signer.Cert.Raw))), el("status", "OK"))
	case "opensession":
		result = el("return", "TESTSESSION")
	case "closesession":
		result = el("return", "", el("status", "OK"))
	case "signhash":
		d, e := decode64(op.value("hash"))
		if e != nil {
			f.t.Fatal(e)
		}
		sig, e := rsa.SignPKCS1v15(rand.Reader, f.signer.Key, crypto.SHA256, d)
		if e != nil {
			f.t.Fatal(e)
		}
		result = el("return", "", el("signature", base64.StdEncoding.EncodeToString(sig)), el("status", "OK"))
	default:
		f.signCalls++
		if f.signCalls == f.failAt {
			result = el("return", "", el("status", "KO"), el("return_code", "0030"))
			break
		}
		content, e := decode64(op.value("binaryinput"))
		if e != nil {
			f.t.Fatal(e)
		}
		var output []byte
		switch op.XMLName.Local {
		case "pkcs7signhash":
			// Like the live service: requiredmark=true is refused, and the
			// account adds the signature timestamp on its own.
			excludeTime := op.value("excludeSigningTime")
			if len(content) != 32 || (excludeTime != "true" && excludeTime != "false") || op.value("countersignature") != "false" || op.value("requiredmark") != "false" {
				f.t.Fatal("pkcs7signhash request")
			}
			mark := TokenMaker(f.tsa.Token)
			if f.noTimestamp {
				mark = nil
			}
			switch f.cmsDefect {
			case "digest":
				content = make([]byte, 32)
			case "oversize":
				mark = nil
			}
			includeTime := excludeTime == "false"
			if f.cmsDefect == "no_signing_time" {
				includeTime = false
			}
			output = detachedCMSCustom(f.t, content, f.signer, mark, includeTime, f.extraCerts, f.extraCRLs, f.cmsDefect)
			if f.cmsDefect == "ber" {
				output = toIndefinite(f.t, output)
			}
			if f.cmsDefect == "attached" {
				sd, _ := parseCMS(output)
				octets, _ := asn1.Marshal([]byte("unexpected"))
				sd.Content.Content = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: octets}
				output, _ = encodeCMS(sd)
			}
			if f.cmsDefect == "oversize" {
				// Well-formed, but beyond the space reserved in the PDF.
				sd, _ := parseCMS(output)
				filler, _ := asn1.Marshal(make([]byte, 40000))
				sd.Signers[0].Unsigned = append(sd.Signers[0].Unsigned, rawAttr(asn1.ObjectIdentifier{1, 2, 3, 4, 5}, filler))
				output, _ = encodeCMS(sd)
			}
		default:
			f.t.Fatalf("unexpected operation %s", op.XMLName.Local)
		}
		if e != nil {
			f.t.Fatal(e)
		}
		result = el("return", "", el("binaryoutput", base64.StdEncoding.EncodeToString(output)), el("status", "OK"))
	}
	response, _ := xml.Marshal(el("Envelope", "", el("Body", "", el(op.XMLName.Local+"Response", "", result))))
	h := http.Header{}
	if f.serverOffset != 0 {
		h.Set("Date", time.Now().Add(f.serverOffset).UTC().Format(http.TimeFormat))
	}
	if f.gatewayErrorAt != 0 && f.signCalls == f.gatewayErrorAt && strings.HasPrefix(op.XMLName.Local, "pkcs7sign") {
		status := f.gatewayStatus
		if status == 0 {
			status = 504
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Header: h}, nil
	}
	var body io.Reader = bytes.NewReader(response)
	if f.truncateAt != 0 && f.signCalls == f.truncateAt && strings.HasPrefix(op.XMLName.Local, "pkcs7sign") {
		body = io.MultiReader(bytes.NewReader(response[:len(response)/2]), errorReader{})
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(body), Header: h}, nil
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// A response lost after Aruba received the request may hide a signature that
// was issued: the item is unknown, says so in the report, and the batch
// exits 4 even when other files succeeded or the manifest cannot be saved.
func TestLostResponseIsUnknownOutcome(t *testing.T) {
	for _, tc := range []struct {
		name     string
		setup    func(*fakeAruba)
		manifest bool
	}{
		{"truncated body", func(f *fakeAruba) { f.truncateAt = 2 }, false},
		{"gateway 504", func(f *fakeAruba) { f.gatewayErrorAt = 2 }, false},
		{"accepted 202 without result", func(f *fakeAruba) { f.gatewayErrorAt, f.gatewayStatus = 2, 202 }, false},
		{"truncated body and lost manifest", func(f *fakeAruba) { f.truncateAt = 2 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, dir := integrationCLI(t)
			tc.setup(f)
			var paths []string
			for _, name := range []string{"a", "b", "c"} {
				path := filepath.Join(dir, name)
				os.WriteFile(path, []byte(name), 0600)
				paths = append(paths, path)
			}
			args := []string{"--continue-on-error"}
			if tc.manifest {
				logs := filepath.Join(dir, "logs")
				os.Mkdir(logs, 0700)
				c.clientFactory = func(string) (*SOAPClient, error) {
					os.Remove(logs)
					return f.client(), nil
				}
				args = append(args, "--manifest", filepath.Join(logs, "m.json"))
			}
			e := executeOperation(c, "sign", append(args, paths...)...)
			if ExitCode(e) != 4 {
				t.Fatal("want exit 4, got", e)
			}
			var report Report
			if json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report) != nil || len(report.Results) != 3 {
				t.Fatal("report", c.Out)
			}
			r := report.Results
			if r[0].Outcome != "completed" || r[1].Outcome != "unknown" || r[2].Outcome != "completed" || len(r[1].Warnings) == 0 {
				t.Fatalf("results %+v", r)
			}
			if f.calls["pkcs7signhash"] != 3 {
				t.Fatal("unknown item retried", f.calls)
			}
		})
	}
}

func TestReportWriteFailureWarnsAgainstRetry(t *testing.T) {
	for _, machine := range []bool{true, false} {
		c, _, dir := integrationCLI(t)
		c.JSON = machine
		path := filepath.Join(dir, "a")
		os.WriteFile(path, []byte("a"), 0600)
		c.Out = failingWriter{}
		e := executeOperation(c, "sign", path)
		if ExitCode(e) != 4 || !strings.Contains(safeError(e), "stdout") || c.emitted.Load() {
			t.Fatal("lost report must say the signature may exist:", machine, e)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func integrationCLI(t *testing.T) (*CLI, *fakeAruba, string) {
	t.Helper()
	dir := t.TempDir()
	keyring.MockInit()
	secret, _ := json.Marshal(Credentials{User: "test-user", Password: "test-password", OTPURI: "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8"})
	keyring.Set("aruba-sign", "test", string(secret))
	cfg := Config{SchemaVersion: 1, Default: "test", Profiles: map[string]Profile{"test": {Store: "keychain", Key: "test", Endpoint: DefaultEndpoint, Domain: "firma"}}}
	path := filepath.Join(dir, "profiles.json")
	if e := saveConfig(path, cfg); e != nil {
		t.Fatal(e)
	}
	f := &fakeAruba{t: t, signer: pki(t, false), tsa: mockTSA(t, pki(t, true)), calls: map[string]int{}}
	c := &CLI{ConfigPath: path, JSON: true, Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, clientFactory: func(string) (*SOAPClient, error) { return f.client(), nil },
		// Tests never reach the network for validation data.
		revocationFetch: func(context.Context, string, string, []byte, string) ([]byte, error) {
			return nil, fmt.Errorf("offline")
		}}
	return c, f, dir
}
func executeOperation(c *CLI, op string, args ...string) error {
	cmd := c.operationCommand(op)
	cmd.SetArgs(args)
	return cmd.ExecuteContext(context.Background())
}

func TestTimestampManifestDoesNotCarryPreflightStatError(t *testing.T) {
	c, f, dir := integrationCLI(t)
	config := Config{SchemaVersion: 1, Default: "public", Profiles: map[string]Profile{"public": {Store: "none", TSAURL: "https://tsa.example.test/tsr"}}}
	if e := saveConfig(c.ConfigPath, config); e != nil {
		t.Fatal(e)
	}
	c.tsaFactory = func(Profile, Credentials) *TSAClient { return &f.tsa }
	path := filepath.Join(dir, "input.bin")
	if e := os.WriteFile(path, []byte("timestamp without personal credentials"), 0600); e != nil {
		t.Fatal(e)
	}
	manifest := filepath.Join(dir, "result.json")
	if e := executeOperation(c, "timestamp", "--manifest", manifest, path); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(manifest)
	var report Report
	if e != nil || json.Unmarshal(b, &report) != nil || len(report.Results) != 1 || report.Results[0].Outcome != "completed" {
		t.Fatal("missing completed manifest", e)
	}
	if len(f.calls) != 0 {
		t.Fatal("timestamp unexpectedly contacted personal signing service", f.calls)
	}
}
func TestBatchSessionEndToEnd(t *testing.T) {
	c, f, dir := integrationCLI(t)
	var paths []string
	for _, name := range []string{"a.bin", "b.bin", "c.bin"} {
		path := filepath.Join(dir, name)
		os.WriteFile(path, []byte(name), 0600)
		paths = append(paths, path)
	}
	args := append([]string{"--timestamp", "required"}, paths...)
	if e := executeOperation(c, "sign", args...); e != nil {
		t.Fatal(safeError(e))
	}
	if f.calls["opensession"] != 1 || f.calls["closesession"] != 1 || f.calls["pkcs7signhash"] != 3 {
		t.Fatal(f.calls)
	}
	for _, path := range paths {
		b, e := os.ReadFile(path + ".p7m")
		if e != nil {
			t.Fatal(e)
		}
		r, e := Verify(context.Background(), b, VerifyOptions{Policy: "integrity"})
		if e != nil || r.Outcome != "valid" || !hasTimestamps(r) {
			t.Fatal("bad batch result", e)
		}
	}
}
func TestBatchPartialNoRetry(t *testing.T) {
	c, f, dir := integrationCLI(t)
	f.failAt = 2
	var paths []string
	for _, name := range []string{"a", "b", "c"} {
		path := filepath.Join(dir, name)
		os.WriteFile(path, []byte(name), 0600)
		paths = append(paths, path)
	}
	args := append([]string{"--continue-on-error"}, paths...)
	e := executeOperation(c, "sign", args...)
	if ExitCode(e) != 7 {
		t.Fatal(e)
	}
	if f.calls["pkcs7signhash"] != 3 || f.calls["closesession"] != 1 {
		t.Fatal("retry or session leak", f.calls)
	}
	if _, e = os.Stat(paths[1] + ".p7m"); !os.IsNotExist(e) {
		t.Fatal("failed output published")
	}
}
func TestPAdESServiceFlow(t *testing.T) {
	c, _, dir := integrationCLI(t)
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", path); e != nil {
		t.Fatal(safeError(e))
	}
	b, e := os.ReadFile(filepath.Join(dir, "input.signed.pdf"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := Verify(context.Background(), b, VerifyOptions{Policy: "integrity"})
	if e != nil || r.Outcome != "valid" || len(r.Signatures) != 1 {
		t.Fatal(r, e)
	}
}
func TestCounterServiceHashFlow(t *testing.T) {
	c, f, dir := integrationCLI(t)
	original := signCMS(t, []byte("original"), pki(t, false))
	r, e := Verify(context.Background(), original, VerifyOptions{Policy: "integrity"})
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "signed.p7m")
	os.WriteFile(path, original, 0600)
	if e := executeOperation(c, "countersign", "--signature", r.Signatures[0].ID, path); e != nil {
		t.Fatal(safeError(e))
	}
	if f.calls["opensession"] != 1 || f.calls["signhash"] != 1 || f.calls["closesession"] != 1 {
		t.Fatal(f.calls)
	}
	output, e := os.ReadFile(filepath.Join(dir, "signed.countersigned.p7m"))
	if e != nil {
		t.Fatal(e)
	}
	v, e := Verify(context.Background(), output, VerifyOptions{Policy: "integrity"})
	if e != nil || v.Outcome != "valid" || signatureCount(v.Signatures) != 2 {
		t.Fatal(v, e)
	}
}
func TestCAdESSignOfPAdESSignedPDF(t *testing.T) {
	c, _, dir := integrationCLI(t)
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", path); e != nil {
		t.Fatal(safeError(e))
	}
	signed := filepath.Join(dir, "input.signed.pdf")
	// Wrapping a PAdES-signed PDF in a CAdES envelope is not a nested signature.
	if e := executeOperation(c, "sign", "--format", "cades", signed); e != nil {
		t.Fatal(safeError(e))
	}
	b, e := os.ReadFile(signed + ".p7m")
	if e != nil {
		t.Fatal(e)
	}
	r, e := Verify(context.Background(), b, VerifyOptions{Policy: "integrity"})
	if e != nil || r.Outcome != "valid" || len(r.Signatures) != 1 {
		t.Fatal(r, e)
	}
	if e := executeOperation(c, "sign", "--format", "pades", signed); ExitCode(e) != 2 {
		t.Fatal("accepted PAdES sign of an already signed PDF", e)
	}
}
