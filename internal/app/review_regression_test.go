package app

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/ocsp"
)

func TestCounterWireSignatureOpenSSL(t *testing.T) {
	p := pki(t, false)
	ctx := context.Background()
	original := signCMS(t, []byte("counter wire interoperability"), p)
	before, e := Verify(ctx, original, VerifyOptions{Policy: "integrity"})
	if e != nil {
		t.Fatal(e)
	}
	var signedHash []byte
	counted, e := counterSignature(ctx, original, before.Signatures[0].ID, p.Cert, func(_ context.Context, d []byte) ([]byte, error) {
		signedHash = bytes.Clone(d)
		return rsa.SignPKCS1v15(rand.Reader, p.Key, crypto.SHA256, d)
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	sd, e := parseCMS(counted)
	if e != nil {
		t.Fatal(e)
	}
	var children []asn1.RawValue
	for _, a := range sd.Signers[0].Unsigned {
		if a.Type.Equal(oidCounter) {
			wire, _ := asn1.Marshal(a.Value)
			if _, e := asn1.UnmarshalWithParams(wire, &children, "set"); e != nil {
				t.Fatal(e)
			}
		}
	}
	if len(children) != 1 {
		t.Fatal("missing counter")
	}
	var wire struct {
		Version   int
		Issuer    asn1.RawValue
		Digest    asn1.RawValue
		Signed    asn1.RawValue `asn1:"optional,tag:0"`
		Algorithm asn1.RawValue
		Signature []byte
	}
	if _, e := asn1.Unmarshal(children[0].FullBytes, &wire); e != nil {
		t.Fatal(e)
	}
	attrs := bytes.Clone(wire.Signed.FullBytes)
	attrs[0] = 0x31
	h := sha256.Sum256(attrs)
	if !bytes.Equal(h[:], signedHash) {
		t.Fatal("wire order differs from signed bytes")
	}
	if e := rsa.VerifyPKCS1v15(&p.Key.PublicKey, crypto.SHA256, h[:], wire.Signature); e != nil {
		t.Fatal(e)
	}
	openssl, e := exec.LookPath("openssl")
	if e != nil {
		t.Skip("OpenSSL unavailable; raw wire check passed")
	}
	dir := t.TempDir()
	key, _ := x509.MarshalPKIXPublicKey(&p.Key.PublicKey)
	for name, b := range map[string][]byte{"key.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key}), "attrs.der": attrs, "sig.bin": wire.Signature} {
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	cmd := exec.Command(openssl, "dgst", "-sha256", "-verify", filepath.Join(dir, "key.pem"), "-signature", filepath.Join(dir, "sig.bin"), filepath.Join(dir, "attrs.der"))
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("OpenSSL raw counter verification: %s %v", out, e)
	}
	var counter cmsSigner
	if _, e := asn1.Unmarshal(children[0].FullBytes, &counter); e != nil {
		t.Fatal(e)
	}
	counter.Signed[0], counter.Signed[1] = counter.Signed[1], counter.Signed[0]
	malformed, _ := asn1.Marshal(counter)
	for i, a := range sd.Signers[0].Unsigned {
		if a.Type.Equal(oidCounter) {
			sd.Signers[0].Unsigned[i] = rawAttr(oidCounter, malformed)
		}
	}
	bad, _ := encodeCMS(sd)
	r, e := Verify(ctx, bad, VerifyOptions{Policy: "integrity"})
	if e == nil && r.Outcome == "valid" {
		t.Fatal("accepted reordered wire attrs")
	}
}

func issueLeaf(t *testing.T, p testPKI, usages []x509.ExtKeyUsage) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "REGRESSION responder"}, NotBefore: p.Root.NotBefore, NotAfter: p.Root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages}
	der, e := x509.CreateCertificate(rand.Reader, template, p.Root, &key.PublicKey, p.RootKey)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return c, key
}
func TestOCSPAuthorisationBindingAndFreshness(t *testing.T) {
	p := pki(t, false)
	at := time.Now().UTC()
	sibling, key := issueLeaf(t, p, nil)
	delegate, delegateKey := issueLeaf(t, p, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning})
	wrongIssuer := pki(t, false)
	cases := []struct {
		name              string
		issuer, responder *x509.Certificate
		key               *rsa.PrivateKey
		duration          time.Duration
		status            int
		want              Check
	}{
		{"issuer good", p.Root, p.Root, p.RootKey, time.Hour, ocsp.Good, Passed},
		{"issuer revoked", p.Root, p.Root, p.RootKey, time.Hour, ocsp.Revoked, Failed},
		{"delegate", p.Root, delegate, delegateKey, time.Hour, ocsp.Good, Passed},
		{"sibling", p.Root, sibling, key, time.Hour, ocsp.Good, Unknown},
		{"self", p.Root, p.Cert, p.Key, time.Hour, ocsp.Good, Unknown},
		{"future window", p.Root, p.Root, p.RootKey, 100 * 365 * 24 * time.Hour, ocsp.Good, Unknown},
		{"wrong issuer ID", wrongIssuer.Root, p.Root, p.RootKey, time.Hour, ocsp.Good, Unknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			template := ocsp.Response{Status: tc.status, SerialNumber: p.Cert.SerialNumber, ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(tc.duration), Certificate: tc.responder, RevokedAt: at.Add(-time.Minute)}
			response, e := ocsp.CreateResponse(tc.issuer, tc.responder, template, tc.key)
			if e != nil {
				t.Fatal(e)
			}
			got := checkRevocation(context.Background(), p.Cert, p.Root, VerifyOptions{At: at, Offline: true, Evidence: [][]byte{response}})
			if got != tc.want {
				t.Fatalf("revocation=%s want=%s", got, tc.want)
			}
		})
	}
}
func TestExplicitDocumentTrustAndExpiry(t *testing.T) {
	p := pki(t, false)
	data := signCMS(t, []byte("old signed data"), p)
	ctx := context.Background()
	roots := x509.NewCertPool()
	roots.AddCert(p.Root)
	r, e := Verify(ctx, data, VerifyOptions{Policy: "trusted", Offline: true, At: time.Now().Add(3 * time.Hour), Roots: roots})
	if e != nil || r.Outcome != "indeterminate" || r.Signatures[0].Checks["trust"] != Unknown {
		t.Fatal(r, e)
	}
	r, e = Verify(ctx, data, VerifyOptions{Policy: "trusted", Offline: true})
	if e != nil || r.Outcome != "indeterminate" {
		t.Fatal("implicit roots", r, e)
	}
	tls, key := issueLeaf(t, p, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	tlsCMS := signCMS(t, []byte("TLS certificate is not a document credential"), testPKI{Cert: tls, Key: key, Root: p.Root, RootKey: p.RootKey})
	r, e = Verify(ctx, tlsCMS, VerifyOptions{Policy: "trusted", Offline: true, Roots: roots})
	if e != nil || r.Outcome != "invalid" || r.Signatures[0].Checks["trust"] != Failed {
		t.Fatal("TLS usage", r, e)
	}
}
func TestAttachedDataAndCLIErrorContracts(t *testing.T) {
	p := pki(t, false)
	cms := signCMS(t, []byte("embedded"), p)
	if _, e := Verify(context.Background(), cms, VerifyOptions{Policy: "integrity", Data: []byte("different"), HasData: true}); e == nil {
		t.Fatal("ignored --data")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file.p7m")
	os.WriteFile(path, cms, 0600)
	for _, tc := range []struct {
		args []string
		code int
	}{{[]string{"verify", "--policy", "qualified", "--json", path}, 8}, {[]string{"verify", "--json", path}, 2}, {[]string{"verify", "--policy", "integrity", "--data", path, "--json", path}, 5}} {
		var out bytes.Buffer
		e := Run(context.Background(), tc.args, &out, &bytes.Buffer{})
		if ExitCode(e) != tc.code {
			t.Fatal("exit", e, out.String())
		}
		// Errors before any report leave stdout empty; Main writes them to stderr.
		if tc.code != 5 {
			if out.Len() != 0 {
				t.Fatal("stdout must stay empty", out.String())
			}
			continue
		}
		var report Report
		if json.Unmarshal(out.Bytes(), &report) != nil {
			t.Fatal("invalid JSON", out.String())
		}
		for _, f := range report.Results {
			if f.Verification != nil && (f.Verification.Policy == "" || f.Verification.Checks == nil) {
				t.Fatal("invalid verification schema", out.String())
			}
		}
	}
}
func TestManifestAndSingleUseOTPPreflight(t *testing.T) {
	for _, mode := range []string{"manifest", "otp"} {
		t.Run(mode, func(t *testing.T) {
			c, f, dir := integrationCLI(t)
			a := filepath.Join(dir, "a")
			b := filepath.Join(dir, "b")
			os.WriteFile(a, []byte("a"), 0600)
			os.WriteFile(b, []byte("b"), 0600)
			args := []string{"--manifest", filepath.Join(dir, "missing", "m.json"), a}
			if mode == "otp" {
				args = []string{"--otp-fd", "3", "--session", "per-file", a, b}
			}
			if e := executeOperation(c, "sign", args...); ExitCode(e) != 2 {
				t.Fatal(e)
			}
			if len(f.calls) > 0 {
				t.Fatal("contacted signing service before preflight", f.calls)
			}
		})
	}
}
func TestBatchReportsNotAttempted(t *testing.T) {
	c, f, dir := integrationCLI(t)
	f.failAt = 1
	var args []string
	for _, name := range []string{"a", "b", "c"} {
		path := filepath.Join(dir, name)
		os.WriteFile(path, []byte(name), 0600)
		args = append(args, path)
	}
	if e := executeOperation(c, "sign", args...); e == nil {
		t.Fatal("expected rejection")
	}
	var report Report
	if json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report) != nil || len(report.Results) != 3 {
		t.Fatal("missing pending entries")
	}
	if report.Results[1].Outcome != "not_attempted" || report.Results[2].Outcome != "not_attempted" {
		t.Fatal(report)
	}
}
func TestDeepPDFIsBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offset := b.Len()
	b.WriteString("1 0 obj\n")
	b.WriteString(strings.Repeat("[", 30000))
	b.WriteString("0")
	b.WriteString(strings.Repeat("]", 30000))
	b.WriteString("\nendobj\n")
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 2\n0000000000 65535 f \n%010d 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", offset, xref)
	for _, op := range []string{"verify", "permissions", "dss"} {
		switch op {
		case "verify":
			if _, e := Verify(context.Background(), b.Bytes(), VerifyOptions{Policy: "integrity"}); e == nil {
				t.Fatal("accepted deep PDF")
			}
		case "permissions":
			if e := pdfModificationAllowed(b.Bytes()); e == nil {
				t.Fatal("accepted deep PDF permissions")
			}
		case "dss":
			_, _ = dssOnlyUpdate(b.Bytes(), int64(len(testPDF())))
		}
	}
}
func TestIntegrityUnknownExceptionIsNarrow(t *testing.T) {
	r := Verification{Policy: "integrity", Outcome: "indeterminate", Checks: map[string]Check{"revision_modifications": Unknown, "other_unknown": Unknown}}
	if verifySucceeded(r) {
		t.Fatal("accepted unrelated unknown")
	}
	delete(r.Checks, "other_unknown")
	if !verifySucceeded(r) {
		t.Fatal("rejected sole declared revision uncertainty")
	}
}

func TestCompressedPDFDepthIsBounded(t *testing.T) {
	var compressed bytes.Buffer
	z := zlib.NewWriter(&compressed)
	z.Write([]byte("1 0 " + strings.Repeat("[", 3000) + "0" + strings.Repeat("]", 3000)))
	z.Close()
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n")
	streamOffset := b.Len()
	fmt.Fprintf(&b, "2 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Length %d /Filter /FlateDecode >>\nstream\n", compressed.Len())
	b.Write(compressed.Bytes())
	b.WriteString("\nendstream\nendobj\n")
	xrefOffset := b.Len()
	var xref bytes.Buffer
	for _, entry := range []struct {
		kind   byte
		offset uint32
		gen    uint16
	}{{0, 0, 65535}, {2, 2, 0}, {1, uint32(streamOffset), 0}, {1, uint32(xrefOffset), 0}} {
		xref.WriteByte(entry.kind)
		binary.Write(&xref, binary.BigEndian, entry.offset)
		binary.Write(&xref, binary.BigEndian, entry.gen)
	}
	fmt.Fprintf(&b, "3 0 obj\n<< /Type /XRef /Size 4 /Root 1 0 R /W [1 4 2] /Length %d >>\nstream\n", xref.Len())
	b.Write(xref.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", xrefOffset)
	if _, e := Verify(context.Background(), b.Bytes(), VerifyOptions{Policy: "integrity"}); e == nil {
		t.Fatal("accepted deep compressed PDF")
	}
}
func TestManifestRaceStillReportsEmittedFiles(t *testing.T) {
	c, f, dir := integrationCLI(t)
	path := filepath.Join(dir, "a")
	os.WriteFile(path, []byte("a"), 0600)
	logs := filepath.Join(dir, "logs")
	os.Mkdir(logs, 0700)
	c.clientFactory = func(string) (*SOAPClient, error) {
		if e := os.Remove(logs); e != nil {
			t.Fatal(e)
		}
		return f.client(), nil
	}
	e := executeOperation(c, "sign", "--manifest", filepath.Join(logs, "result.json"), path)
	if ExitCode(e) != 7 || f.signCalls != 1 {
		t.Fatal(e, f.signCalls)
	}
	var report Report
	if json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report) != nil || len(report.Results) != 1 || report.Results[0].Outcome != "completed" {
		t.Fatal("lost successful results", c.Out.(*bytes.Buffer).String())
	}
}
func TestCaseInsensitiveBatchCollision(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("case insensitive preflight only on macOS/Windows")
	}
	dir := t.TempDir()
	var paths []string
	for i, name := range []string{"a.bin", "A.bin"} {
		sub := filepath.Join(dir, fmt.Sprint(i))
		os.Mkdir(sub, 0700)
		path := filepath.Join(sub, name)
		os.WriteFile(path, []byte(name), 0600)
		paths = append(paths, path)
	}
	if _, e := prepare(paths, dir, "sign", "cades"); ExitCode(e) != 2 {
		t.Fatal("missed case collision", e)
	}
}
func TestSSRFTranslatedAndSharedSpace(t *testing.T) {
	for _, s := range []string{"100.64.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1", "2002:7f00:1::", "::ffff:127.0.0.1"} {
		if publicIP(net.ParseIP(s)) {
			t.Fatal("accepted", s)
		}
	}
	if !publicIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public address rejected")
	}
}
func TestMissingBindingAndBareTSTToken(t *testing.T) {
	p := pki(t, false)
	cms, e := pkcs7.NewSignedData([]byte("basic CMS"))
	if e != nil {
		t.Fatal(e)
	}
	cms.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if e := cms.AddSigner(p.Cert, p.Key, pkcs7.SignerInfoConfig{}); e != nil {
		t.Fatal(e)
	}
	wire, e := cms.Finish()
	if e != nil {
		t.Fatal(e)
	}
	r, e := Verify(context.Background(), wire, VerifyOptions{Policy: "integrity"})
	if e != nil || r.Outcome != "valid" || r.Signatures[0].Checks["certificate_binding"] != NA {
		t.Fatal(r, e)
	}
	tsa := mockTSA(t, pki(t, true))
	token, e := tsa.Token(context.Background(), []byte("data"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e := Verify(context.Background(), token, VerifyOptions{Policy: "integrity"}); ExitCode(e) != 8 {
		t.Fatal("bare timestamp mislabeled as CAdES", e)
	}
}
func TestDataOptionBindsTSDAndRejectsPDF(t *testing.T) {
	ctx := context.Background()
	if _, e := Verify(ctx, testPDF(), VerifyOptions{Policy: "integrity", Data: []byte("x"), HasData: true}); ExitCode(e) != 2 {
		t.Fatal("--data accepted for PDF", e)
	}
	token, e := mockTSA(t, pki(t, true)).Token(ctx, []byte("tsd content"))
	if e != nil {
		t.Fatal(e)
	}
	tsd, e := makeTSD([]byte("tsd content"), token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := Verify(ctx, tsd, VerifyOptions{Policy: "integrity", Data: []byte("other"), HasData: true}); ExitCode(e) != 5 {
		t.Fatal("--data ignored for TSD", e)
	}
	if _, e := Verify(ctx, tsd, VerifyOptions{Policy: "integrity", Data: []byte("tsd content"), HasData: true}); e != nil {
		t.Fatal("matching --data rejected for TSD", e)
	}
}
func TestOnlineOCSPUsesCurrentTime(t *testing.T) {
	p := pki(t, false)
	now := time.Now().UTC()
	response, e := ocsp.CreateResponse(p.Root, p.Root, ocsp.Response{Status: ocsp.Good, SerialNumber: p.Cert.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, p.RootKey)
	if e != nil {
		t.Fatal(e)
	}
	p.Cert.OCSPServer = []string{"http://ocsp.test"}
	fetch := func(context.Context, string, string, []byte, string) ([]byte, error) { return response, nil }
	// A timestamp from half an hour ago: a fresh online answer describes the
	// present, so it must not be rejected for postdating the evaluation time.
	got := checkRevocation(context.Background(), p.Cert, p.Root, VerifyOptions{At: now.Add(-30 * time.Minute), fetch: fetch})
	if got != Passed {
		t.Fatalf("revocation=%s want=%s", got, Passed)
	}
}
func TestSharedObjectStreamDecodedOnce(t *testing.T) {
	const n = 20000
	var header, body bytes.Buffer
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&header, "%d %d ", i, body.Len())
		if i == 1 {
			body.WriteString("<< /Type /Catalog >> ")
		} else {
			fmt.Fprintf(&body, "<< /V %d >> ", i)
		}
	}
	var compressed bytes.Buffer
	z := zlib.NewWriter(&compressed)
	z.Write(header.Bytes())
	z.Write(body.Bytes())
	z.Close()
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n")
	streamID, xrefID := n+1, n+2
	streamOffset := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /ObjStm /N %d /First %d /Length %d /Filter /FlateDecode >>\nstream\n", streamID, n, header.Len(), compressed.Len())
	b.Write(compressed.Bytes())
	b.WriteString("\nendstream\nendobj\n")
	xrefOffset := b.Len()
	var xref bytes.Buffer
	entry := func(kind byte, field uint32, index uint16) {
		xref.WriteByte(kind)
		binary.Write(&xref, binary.BigEndian, field)
		binary.Write(&xref, binary.BigEndian, index)
	}
	entry(0, 0, 65535)
	for i := 1; i <= n; i++ {
		entry(2, uint32(streamID), uint16(i-1))
	}
	entry(1, uint32(streamOffset), 0)
	entry(1, uint32(xrefOffset), 0)
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /Root 1 0 R /W [1 4 2] /Length %d >>\nstream\n", xrefID, xrefID+1, xref.Len())
	b.Write(xref.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", xrefOffset)
	start := time.Now()
	if e := pdfModificationAllowed(b.Bytes()); e != nil {
		t.Fatal("rejected valid object stream PDF", e)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatal("object stream decoded per lookup", elapsed)
	}
}
func TestExpiredTSACurrentCRLIsNotProof(t *testing.T) {
	p := pki(t, false)
	now := time.Now().UTC()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "EXPIRED TSA"}, NotBefore: now.Add(-50 * time.Minute), NotAfter: now.Add(-10 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, CRLDistributionPoints: []string{"http://crl.test"}}
	der, e := x509.CreateCertificate(rand.Reader, template, p.Root, &key.PublicKey, p.RootKey)
	if e != nil {
		t.Fatal(e)
	}
	tsa, _ := x509.ParseCertificate(der)
	// Revoked entries may be dropped from a CRL once the certificate expires.
	crl, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, p.Root, p.RootKey)
	if e != nil {
		t.Fatal(e)
	}
	fetch := func(context.Context, string, string, []byte, string) ([]byte, error) { return crl, nil }
	got := checkRevocation(context.Background(), tsa, p.Root, VerifyOptions{At: now.Add(-30 * time.Minute), fetch: fetch})
	if got != Unknown {
		t.Fatalf("revocation=%s want=%s", got, Unknown)
	}
}
func TestLargeTaggedPDFWithinBudget(t *testing.T) {
	const n = 200000
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, n+1)
	for i := 1; i <= n; i++ {
		offsets[i] = b.Len()
		if i == 1 {
			fmt.Fprintf(&b, "1 0 obj\n<< /Type /Catalog >>\nendobj\n")
		} else {
			fmt.Fprintf(&b, "%d 0 obj\n<< /Type /StructElem /S /P /P 1 0 R /K %d >>\nendobj\n", i, i)
		}
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", n+1)
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", n+1, xref)
	if e := pdfModificationAllowed(b.Bytes()); e != nil {
		t.Fatal("rejected large legitimate PDF", e)
	}
}
func TestObjectStreamHeaderEndingAtFirst(t *testing.T) {
	var compressed bytes.Buffer
	z := zlib.NewWriter(&compressed)
	z.Write([]byte("1 0<< /Type /Catalog >>"))
	z.Close()
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n")
	streamOffset := b.Len()
	fmt.Fprintf(&b, "2 0 obj\n<< /Type /ObjStm /N 1 /First 3 /Length %d /Filter /FlateDecode >>\nstream\n", compressed.Len())
	b.Write(compressed.Bytes())
	b.WriteString("\nendstream\nendobj\n")
	xrefOffset := b.Len()
	var xref bytes.Buffer
	for _, entry := range []struct {
		kind   byte
		offset uint32
		gen    uint16
	}{{0, 0, 65535}, {2, 2, 0}, {1, uint32(streamOffset), 0}, {1, uint32(xrefOffset), 0}} {
		xref.WriteByte(entry.kind)
		binary.Write(&xref, binary.BigEndian, entry.offset)
		binary.Write(&xref, binary.BigEndian, entry.gen)
	}
	fmt.Fprintf(&b, "3 0 obj\n<< /Type /XRef /Size 4 /Root 1 0 R /W [1 4 2] /Length %d >>\nstream\n", xref.Len())
	b.Write(xref.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", xrefOffset)
	if e := pdfModificationAllowed(b.Bytes()); e != nil {
		t.Fatal("rejected header ending at First", e)
	}
}
