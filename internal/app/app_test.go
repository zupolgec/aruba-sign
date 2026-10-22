package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/ocsp"
)

type testPKI struct {
	Cert, Root   *x509.Certificate
	Key, RootKey *rsa.PrivateKey
}

func pki(t *testing.T, tsa bool) testPKI {
	t.Helper()
	rk, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Aruba CLI TEST ROOT"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, root, root, &rk.PublicKey, rk)
	if e != nil {
		t.Fatal(e)
	}
	root, _ = x509.ParseCertificate(der)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "TEST SIGNER"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment, NotBefore: root.NotBefore, NotAfter: root.NotAfter}
	if tsa {
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
		v, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		leaf.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: v}}
	}
	der, e = x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rk)
	if e != nil {
		t.Fatal(e)
	}
	cert, _ := x509.ParseCertificate(der)
	return testPKI{cert, root, key, rk}
}
func signCMS(t *testing.T, data []byte, p testPKI) []byte {
	t.Helper()
	sd, e := pkcs7.NewSignedData(data)
	if e != nil {
		t.Fatal(e)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	a, _ := signingCertAttribute(p.Cert)
	var value asn1.RawValue
	asn1.Unmarshal(a.Value.Bytes, &value)
	e = sd.AddSigner(p.Cert, p.Key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{{Type: oidSigningCertV2, Value: value}}})
	if e != nil {
		t.Fatal(e)
	}
	sd.AddCertificate(p.Root)
	out, e := sd.Finish()
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func mockTSA(t *testing.T, p testPKI) TSAClient {
	return TSAClient{Request: func(ctx context.Context, b []byte) ([]byte, error) {
		q, e := timestamp.ParseRequest(b)
		if e != nil {
			return nil, e
		}
		ts := timestamp.Timestamp{HashAlgorithm: q.HashAlgorithm, HashedMessage: q.HashedMessage, Time: time.Now().UTC(), SerialNumber: big.NewInt(4), Policy: asn1.ObjectIdentifier{1, 2, 3, 4}, Nonce: q.Nonce, Certificates: []*x509.Certificate{p.Root}, AddTSACertificate: true}
		return ts.CreateResponse(p.Cert, p.Key)
	}}
}
func TestTOTPVectors(t *testing.T) {
	vectors := []struct{ alg, seed, want string }{{"SHA1", "12345678901234567890", "94287082"}, {"SHA256", "12345678901234567890123456789012", "46119246"}, {"SHA512", "1234567890123456789012345678901234567890123456789012345678901234", "90693936"}}
	for _, v := range vectors {
		seed := base32Seed([]byte(v.seed))
		uri := "otpauth://totp/test?secret=" + seed + "&digits=8&algorithm=" + v.alg
		got, e := generateOTP(uri, time.Unix(59, 0))
		if e != nil || got != v.want {
			t.Fatalf("%s got %s %v", v.alg, got, e)
		}
	}
	for _, u := range []string{"otpauth://hotp/t?secret=AAAA", "otpauth://totp/t?secret=AAAA&algorithm=MD5", "otpauth://totp/t?secret=AAAA&period=0"} {
		if _, e := generateOTP(u, time.Now()); e == nil {
			t.Fatal("accepted invalid TOTP")
		}
	}
}
func base32Seed(b []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var n uint
	bits := uint(0)
	var out strings.Builder
	for _, v := range b {
		n = n<<8 | uint(v)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(alphabet[(n>>bits)&31])
		}
	}
	if bits > 0 {
		out.WriteByte(alphabet[(n<<(5-bits))&31])
	}
	return out.String()
}
func TestCMSIntegrityAndCounterTarget(t *testing.T) {
	ctx := context.Background()
	p := pki(t, false)
	data := []byte{0, 1, 2, 255}
	signed := signCMS(t, data, p)
	opts := VerifyOptions{Policy: "integrity", Offline: true}
	r, e := Verify(ctx, signed, opts)
	if e != nil || r.Outcome != "valid" || len(r.Signatures) != 1 {
		t.Fatalf("initial: %+v %v", r, e)
	}
	second := pki(t, false)
	sd, e := parseCMS(signed)
	if e != nil {
		t.Fatal(e)
	}
	other := signCMS(t, data, second)
	osd, _ := parseCMS(other)
	sd.Signers = append(sd.Signers, osd.Signers...)
	appendCertificate(&sd, second.Cert)
	dual, _ := encodeCMS(sd)
	before, e := Verify(ctx, dual, opts)
	if e != nil || before.Outcome != "valid" {
		t.Fatal(before, e)
	}
	target := before.Signatures[0].ID
	counter := pki(t, false)
	out, e := counterSignature(ctx, dual, target, counter.Cert, func(ctx context.Context, d []byte) ([]byte, error) {
		return rsa.SignPKCS1v15(rand.Reader, counter.Key, crypto.SHA256, d)
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	after, e := Verify(ctx, out, opts)
	if e != nil || after.Outcome != "valid" {
		_, end, berr := normaliseBER(out, 0, 0)
		t.Fatalf("verify=%v ber=%v end=%d len=%d head=%x", e, berr, end, len(out), out[:10])
	}
	count := 0
	for _, s := range after.Signatures {
		if len(s.CounterSignatures) > 0 {
			if s.ID != target {
				t.Fatal("counter on wrong parent")
			}
			count++
		}
	}
	if count != 1 || !preservesSignatures(before.Signatures, after.Signatures) {
		t.Fatal("wrong signature preservation")
	}
	modified := bytes.Replace(signed, data, []byte{0, 1, 2, 254}, 1)
	bad, e := Verify(ctx, modified, opts)
	if e == nil && bad.Outcome != "invalid" {
		t.Fatal("accepted tampering")
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.Root)
	trusted, e := Verify(ctx, signed, VerifyOptions{Policy: "trusted", Offline: true, Roots: roots})
	if e != nil || trusted.Outcome != "indeterminate" || trusted.Signatures[0].Checks["trust"] != Passed {
		t.Fatal(trusted, e)
	}
}
func TestTimestampsBindingsTSDAndNonce(t *testing.T) {
	ctx := context.Background()
	tp := pki(t, true)
	tsa := mockTSA(t, tp)
	data := []byte("standalone unsigned document")
	reply, e := tsa.Stamp(ctx, data)
	if e != nil {
		t.Fatal(e)
	}
	r, e := Verify(ctx, reply, VerifyOptions{Policy: "integrity", Data: data, HasData: true})
	if e != nil || r.Outcome != "valid" {
		t.Fatal(r, e)
	}
	r, e = Verify(ctx, reply, VerifyOptions{Policy: "integrity", Data: []byte("different"), HasData: true})
	if e == nil {
		t.Fatal("accepted wrong timestamp data", r)
	}
	token, e := tsa.Token(ctx, data)
	if e != nil {
		t.Fatal(e)
	}
	tsd, e := makeTSD(data, token)
	if e != nil {
		t.Fatal(e)
	}
	extracted, _, e := parseTSD(tsd)
	if e != nil || !bytes.Equal(extracted, data) {
		t.Fatal("TSD extraction", e)
	}
	r, e = Verify(ctx, tsd, VerifyOptions{Policy: "integrity"})
	if e != nil || r.Outcome != "valid" {
		t.Fatal(r, e)
	}
	p := pki(t, false)
	signed := signCMS(t, []byte("signed"), p)
	before, _ := Verify(ctx, signed, VerifyOptions{Policy: "integrity"})
	out, e := addCMSTimestamp(ctx, signed, before.Signatures[0].ID, tsa.Token)
	if e != nil {
		t.Fatal(e)
	}
	after, e := Verify(ctx, out, VerifyOptions{Policy: "integrity"})
	if e != nil || after.Outcome != "valid" || !hasTimestamps(after) || after.Signatures[0].ID != before.Signatures[0].ID {
		t.Fatal(after, e)
	}
	replay := TSAClient{Request: func(context.Context, []byte) ([]byte, error) { return reply, nil }}
	if _, e = replay.Stamp(ctx, data); e == nil {
		t.Fatal("accepted nonce replay")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestSOAPSecretsEscapingAndSafeErrors(t *testing.T) {
	ctx := context.Background()
	calls := 0
	secret := "fake <&password"
	s := &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(r.Body)
		if bytes.Contains(b, []byte(secret)) || !bytes.Contains(b, []byte("fake &lt;&amp;password")) {
			t.Fatal("XML escaping missing")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`<Envelope><status>KO</status><return_code>0001</return_code><description>fake secret</description></Envelope>`)), Header: http.Header{}}, nil
	})}}
	_, e := s.Call(ctx, "listCert", ident("Identity", Credentials{User: "fake", Password: secret, Domain: "firma"}, ""))
	if e == nil || strings.Contains(e.Error(), "secret") || calls != 1 {
		t.Fatal("unsafe error or retry", e)
	}
	if _, e = NewSOAP("http://arss.arubapec.it"); e == nil {
		t.Fatal("accepted plaintext endpoint")
	}
	if _, e = NewSOAP("https://evil.example/test"); e == nil {
		t.Fatal("accepted unknown host")
	}
}
func TestPreflightAndAtomicPublish(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "input.bin")
	os.WriteFile(in, []byte("data"), 0600)
	inputs, e := prepare([]string{in}, "", "sign", "cades")
	if e != nil {
		t.Fatal(e)
	}
	if e = publish(inputs[0].Output, []byte("first")); e != nil {
		t.Fatal(e)
	}
	if e = publish(inputs[0].Output, []byte("second")); e == nil {
		t.Fatal("overwrote existing output")
	}
	b, _ := os.ReadFile(inputs[0].Output)
	if string(b) != "first" {
		t.Fatal("changed original")
	}
	if _, e = prepare([]string{in}, "", "sign", "cades"); e == nil {
		t.Fatal("preflight ignored output collision")
	}
}
func testPDF() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := []int{0}
	objects := []string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>", "<< /Length 91 >>\nstream\nBT /F1 12 Tf 60 720 Td (Technical signing test - no contractual obligation.) Tj ET\nendstream", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}
	for i, s := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, s)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 6\n0000000000 65535 f \n")
	for _, o := range offsets[1:] {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xref)
	return b.Bytes()
}
func TestPDFTimestampAndTamper(t *testing.T) {
	ctx := context.Background()
	p := pki(t, true)
	pdf := testPDF()
	out, e := pdfTimestamp(ctx, pdf, mockTSA(t, p))
	if e != nil {
		t.Fatal(e)
	}
	r, e := Verify(ctx, out, VerifyOptions{Policy: "integrity"})
	if e != nil || r.Outcome != "valid" || len(r.Timestamps) != 1 {
		t.Fatal(r, e)
	}
	if !bytes.HasPrefix(out, pdf) {
		t.Fatal("PDF rewritten")
	}
	bad := bytes.Replace(out, []byte("Technical signing"), []byte("Arbitrary signing"), 1)
	if _, e = Verify(ctx, bad, VerifyOptions{Policy: "integrity"}); e == nil {
		t.Fatal("timestamp tamper not rejected")
	}
}
func TestCLIReportsAndDryRunNoCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	os.WriteFile(path, []byte("data"), 0600)
	var out, errout bytes.Buffer
	e := Run(context.Background(), []string{"sign", "--dry-run", "--json", path}, &out, &errout)
	if e != nil || !strings.Contains(out.String(), `"planned"`) {
		t.Fatal(out.String(), e)
	}
	out.Reset()
	e = Run(context.Background(), []string{"sign", "--timestamp", "off", path}, &out, &errout)
	if ExitCode(e) != 8 {
		t.Fatal(e)
	}
}

// Explicit opt-in creates only synthetic unsigned inputs, never calls Aruba.
func TestWriteSyntheticInputs(t *testing.T) {
	dir := os.Getenv("ARUBA_TEST_INPUT_DIR")
	if dir == "" {
		t.Skip("no fixture export requested")
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string][]byte{"one.txt": []byte("Technical test one. No contractual obligation.\n"), "two.bin": {0, 1, 255, 10}, "sample.pdf": testPDF()} {
		if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestPEMRootLoading(t *testing.T) {
	p := pki(t, false)
	path := filepath.Join(t.TempDir(), "root.pem")
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Root.Raw}), 0600)
	roots, e := LoadRoots(path)
	if e != nil || len(roots.Subjects()) != 1 {
		t.Fatal(e)
	}
}

func TestEmbeddedOCSPAndUnknownTrust(t *testing.T) {
	ctx := context.Background()
	p := pki(t, false)
	data := signCMS(t, []byte("OCSP evidence test"), p)
	sd, e := parseCMS(data)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.Root)
	for _, status := range []int{ocsp.Good, ocsp.Revoked} {
		template := ocsp.Response{Status: status, SerialNumber: p.Cert.SerialNumber, ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Minute), RevokedAt: time.Now().Add(-2 * time.Minute), RevocationReason: ocsp.KeyCompromise}
		response, e := ocsp.CreateResponse(p.Root, p.Root, template, p.RootKey)
		if e != nil {
			t.Fatal(e)
		}
		other, _ := asn1.Marshal(struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue
		}{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 16, 2}, asn1.RawValue{FullBytes: response}})
		var raw asn1.RawValue
		asn1.Unmarshal(other, &raw)
		raw.Class = 2
		raw.Tag = 1
		raw.FullBytes = nil
		encoded, _ := asn1.Marshal(raw)
		sd.Version = 5
		sd.CRLs = asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: encoded}
		cms, e := encodeCMS(sd)
		if e != nil {
			t.Fatal(e)
		}
		report, e := Verify(ctx, cms, VerifyOptions{Policy: "trusted", Offline: true, Roots: roots})
		if e != nil {
			t.Fatal(e)
		}
		want := "valid"
		if status == ocsp.Revoked {
			want = "invalid"
		}
		if report.Outcome != want {
			t.Fatalf("status=%d report=%+v", status, report)
		}
	}
}
func TestEmptyCMSAndMalformedBER(t *testing.T) {
	p := pki(t, false)
	data := signCMS(t, []byte{}, p)
	r, e := Verify(context.Background(), data, VerifyOptions{Policy: "integrity"})
	if e != nil || r.Outcome != "valid" {
		t.Fatal(r, e)
	}
	sd, e := parseCMS(data)
	if e != nil {
		t.Fatal(e)
	}
	content, e := contentBytes(sd)
	if e != nil || len(content) != 0 {
		t.Fatal(e)
	}
	for _, b := range [][]byte{{0x30, 0x80}, {4, 0x80, 0, 0}, {0x30, 0x84, 255, 255, 255, 255}, {0x30, 0, 1}} {
		if _, e := parseCMS(b); e == nil {
			t.Fatal("accepted malformed CMS")
		}
	}
}
func TestExistingLocalBERFixture(t *testing.T) {
	b, e := os.ReadFile("../../test-output/prova-firma-soap.txt.p7m")
	if os.IsNotExist(e) {
		t.Skip("local-only fixture absent")
	}
	if e != nil {
		t.Fatal(e)
	}
	sd, e := parseCMS(b)
	if e != nil || len(embeddedOCSP(sd)) == 0 {
		t.Fatal("BER/evidence parsing failed", e)
	}
	r, e := Verify(context.Background(), b, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil || r.Outcome != "valid" || !hasTimestamps(r) {
		t.Fatal("local fixture verification failed", e)
	}
}
func TestPublicNetworkPolicy(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:1", "http://[::1]:1", "http://169.254.169.254/latest/meta-data"} {
		if _, e := publicRequest(context.Background(), u, "GET", nil, "", "", "", ""); e == nil {
			t.Fatal("private network allowed")
		}
	}
}
func FuzzASN1AndCMS(f *testing.F) {
	for _, b := range [][]byte{{0x30, 0x80, 0, 0}, {0x30, 0}, {0x30, 0x82, 0, 255}, {4, 1, 0}} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			t.Skip()
		}
		parseCMS(b)
	})
}

func TestTimestampSelectedCounterPreservesParent(t *testing.T) {
	ctx := context.Background()
	p := pki(t, false)
	signed := signCMS(t, []byte("counter timestamp test"), p)
	before, e := Verify(ctx, signed, VerifyOptions{Policy: "integrity"})
	if e != nil {
		t.Fatal(e)
	}
	counted, e := counterSignature(ctx, signed, before.Signatures[0].ID, p.Cert, func(_ context.Context, d []byte) ([]byte, error) {
		return rsa.SignPKCS1v15(rand.Reader, p.Key, crypto.SHA256, d)
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	report, e := Verify(ctx, counted, VerifyOptions{Policy: "integrity"})
	if e != nil {
		t.Fatal(e)
	}
	target := report.Signatures[0].CounterSignatures[0].ID
	tsa := mockTSA(t, pki(t, true))
	marked, e := addCMSTimestamp(ctx, counted, target, tsa.Token)
	if e != nil {
		t.Fatal(e)
	}
	result, e := Verify(ctx, marked, VerifyOptions{Policy: "integrity"})
	if e != nil || result.Outcome != "valid" || !preservesSignatures(report.Signatures, result.Signatures) || len(result.Signatures[0].Timestamps) != 0 || len(result.Signatures[0].CounterSignatures[0].Timestamps) != 1 {
		t.Fatal("counter timestamp target/preservation", e, result)
	}
}
