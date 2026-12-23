package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/ocsp"
)

// chainPKI creates a 3-level test PKI (Root -> Intermediate -> Leaf) to test
// certificate chain preservation and trusted verification.
type chainPKI struct {
	testPKI
	Inter    *x509.Certificate
	InterKey *rsa.PrivateKey
}

func makeChainPKI(t *testing.T, cn string) chainPKI {
	t.Helper()
	rk, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: cn + " ROOT"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
	}
	rootDER, e := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rk.PublicKey, rk)
	if e != nil {
		t.Fatal(e)
	}
	root, _ := x509.ParseCertificate(rootDER)

	ik, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: cn + " INTERMEDIATE"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
	}
	interDER, e := x509.CreateCertificate(rand.Reader, interTmpl, root, &ik.PublicKey, rk)
	if e != nil {
		t.Fatal(e)
	}
	inter, _ := x509.ParseCertificate(interDER)

	lk, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn + " SIGNER"},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(2 * time.Hour),
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leafTmpl, inter, &lk.PublicKey, ik)
	if e != nil {
		t.Fatal(e)
	}
	leaf, _ := x509.ParseCertificate(leafDER)

	return chainPKI{
		testPKI:  testPKI{Cert: leaf, Root: root, Key: lk, RootKey: rk},
		Inter:    inter,
		InterKey: ik,
	}
}

func makeOtherRevocationOCSP(t *testing.T, cert, issuer *x509.Certificate, issuerKey *rsa.PrivateKey) []byte {
	t.Helper()
	tmpl := ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: cert.SerialNumber,
		ThisUpdate:   time.Now().Add(-time.Minute),
		NextUpdate:   time.Now().Add(time.Hour),
	}
	resp, e := ocsp.CreateResponse(issuer, issuer, tmpl, issuerKey)
	if e != nil {
		t.Fatal(e)
	}
	other, _ := asn1.Marshal(struct {
		OID   asn1.ObjectIdentifier
		Value asn1.RawValue
	}{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 16, 2}, asn1.RawValue{FullBytes: resp}})
	var raw asn1.RawValue
	asn1.Unmarshal(other, &raw)
	raw.Class = 2
	raw.Tag = 1
	raw.FullBytes = nil
	encoded, e := asn1.Marshal(raw)
	if e != nil {
		t.Fatal(e)
	}
	return encoded
}

func makeSyntheticCRL(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, number int64) []byte {
	t.Helper()
	now := time.Now().UTC()
	crl, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(number),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
	}, issuer, issuerKey)
	if e != nil {
		t.Fatal(e)
	}
	return crl
}

func assertPayloadNeverSent(t *testing.T, requests [][]byte, wantDigest []byte, forbidden ...[]byte) {
	t.Helper()
	sawDigest := false
	for i, req := range requests {
		for _, secret := range forbidden {
			if len(secret) == 0 {
				continue
			}
			if bytes.Contains(req, secret) {
				t.Fatalf("SOAP request #%d leaked raw payload bytes", i)
			}
			b64 := []byte(base64.StdEncoding.EncodeToString(secret))
			if bytes.Contains(req, b64) {
				t.Fatalf("SOAP request #%d leaked base64-encoded payload", i)
			}
		}
		var env Element
		if xml.Unmarshal(req, &env) != nil {
			t.Fatalf("SOAP request #%d invalid XML", i)
		}
		for _, bin := range env.find("binaryinput") {
			raw, e := decode64(bin.Text)
			if e != nil || len(raw) != sha256.Size {
				t.Fatalf("SOAP request #%d binaryinput must always be 32-byte SHA-256, got len=%d err=%v", i, len(raw), e)
			}
			if len(wantDigest) > 0 && bytes.Equal(raw, wantDigest) {
				sawDigest = true
			}
		}
	}
	if len(wantDigest) > 0 && !sawDigest {
		t.Fatal("expected 32-byte SHA-256 digest was never sent in binaryinput")
	}
}

func assertDERSetOrdered(t *testing.T, label string, body []byte) {
	t.Helper()
	var prev []byte
	for rest := body; len(rest) > 0; {
		var raw asn1.RawValue
		var e error
		rest, e = asn1.Unmarshal(rest, &raw)
		if e != nil {
			t.Fatalf("%s: invalid ASN.1 element: %v", label, e)
		}
		if prev != nil && bytes.Compare(prev, raw.FullBytes) > 0 {
			t.Fatalf("%s: SET elements out of DER order", label)
		}
		prev = raw.FullBytes
	}
}

func TestLocalCAdESSignNeverUploadsDocument(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"confidential text", []byte("CONFIDENTIAL-CONTRACT-BODY-NEVER-LEAVE-DEVICE-9f8e7d6c")},
		{"binary with NUL and FF", append([]byte{0x00, 0x01, 0xff, 0x00}, []byte("BINARY-SECRET-MARKER-00FF")...)},
		{"empty document", []byte{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, f, dir := integrationCLI(t)
			chain := makeChainPKI(t, "CADES-ONE")
			tsaPKI := pki(t, true)
			f.signer = chain.testPKI
			f.extraCerts = []*x509.Certificate{chain.Inter}
			// ARSS returns embedded OCSP and a CRL directly in the pkcs7signhash response.
			crl := makeSyntheticCRL(t, chain.Inter, chain.InterKey, 1)
			f.extraCRLs = [][]byte{
				makeOtherRevocationOCSP(t, chain.Cert, chain.Inter, chain.InterKey),
				makeOtherRevocationOCSP(t, chain.Inter, chain.Root, chain.RootKey),
				makeOtherRevocationOCSP(t, tsaPKI.Cert, tsaPKI.Root, tsaPKI.RootKey),
				crl,
			}
			f.tsa = mockTSA(t, tsaPKI)

			path := filepath.Join(dir, "doc.bin")
			if e := os.WriteFile(path, tc.data, 0o600); e != nil {
				t.Fatal(e)
			}
			if e := executeOperation(c, "sign", "--format", "cades", "--timestamp", "required", path); e != nil {
				t.Fatal(safeError(e))
			}

			if f.calls["pkcs7signhash"] != 1 || f.calls["pkcs7signV2"] != 0 || f.calls["addpkcs7sign"] != 0 {
				t.Fatalf("unexpected SOAP operations: %v", f.calls)
			}
			wantDigest := sha256.Sum256(tc.data)
			assertPayloadNeverSent(t, f.requests, wantDigest[:], tc.data)

			// Verify excludeSigningTime=false for CAdES.
			foundHashReq := false
			for _, raw := range f.requests {
				var env Element
				if xml.Unmarshal(raw, &env) != nil {
					t.Fatal("invalid SOAP XML")
				}
				for _, op := range env.find("pkcs7signhash") {
					foundHashReq = true
					if op.value("excludeSigningTime") != "false" {
						t.Fatalf("CAdES must keep signingTime (excludeSigningTime=false), got %q", op.value("excludeSigningTime"))
					}
					if op.value("countersignature") != "false" {
						t.Fatalf("unexpected countersignature=%q", op.value("countersignature"))
					}
				}
			}
			if !foundHashReq {
				t.Fatal("pkcs7signhash request not recorded")
			}

			outBytes, e := os.ReadFile(path + ".p7m")
			if e != nil {
				t.Fatal(e)
			}
			// Verify integrity and ETSI CAdES-B-T attributes.
			v, e := Verify(context.Background(), outBytes, VerifyOptions{Policy: "integrity", Offline: true})
			if e != nil || v.Outcome != "valid" || len(v.Signatures) != 1 {
				t.Fatalf("integrity verification failed: %v %+v", e, v)
			}
			sig := v.Signatures[0]
			if !sig.CAdES || sig.Checks["certificate_binding"] != Passed || sig.Checks["signed_attributes"] != Passed || len(sig.Timestamps) != 1 {
				t.Fatalf("CAdES-B-T checks failed: %+v", sig)
			}
			sd, e := parseCMS(outBytes)
			if e != nil {
				t.Fatal(e)
			}
			if sd.Version != 5 {
				t.Fatalf("CMS version with embedded OCSP must be 5, got %d", sd.Version)
			}
			if len(embeddedOCSP(sd)) != 3 || !bytes.Contains(sd.CRLs.Bytes, crl) {
				t.Fatalf("embedded OCSP or CRL from ARSS lost: ocsps=%d", len(embeddedOCSP(sd)))
			}
			assertDERSetOrdered(t, "certificates", sd.Certificates.Bytes)
			assertDERSetOrdered(t, "crls", sd.CRLs.Bytes)

			extracted, e := contentBytes(sd)
			if e != nil || !bytes.Equal(extracted, tc.data) {
				t.Fatalf("extracted content mismatch: got %x want %x err=%v", extracted, tc.data, e)
			}

			// Verify trusted policy directly on the published file without post-hoc modification.
			roots := x509.NewCertPool()
			roots.AddCert(chain.Root)
			roots.AddCert(tsaPKI.Root)
			trusted, e := Verify(context.Background(), outBytes, VerifyOptions{Policy: "trusted", Offline: true, Roots: roots})
			if e != nil || trusted.Outcome != "valid" {
				t.Fatalf("trusted verification on published .p7m failed: %v %+v", e, trusted)
			}
		})
	}
}

func TestLocalCAdESCosignPreservesAllAndNeverUploadsDocument(t *testing.T) {
	ctx := context.Background()
	original := []byte("ORIGINAL-SECRET-DOCUMENT-FOR-PARALLEL-COSIGN-1234567890")

	// Build an existing .p7m: signer1 (3-level chain) + timestamp + countersignature (with timestamp) + OCSP + CRL.
	chain1 := makeChainPKI(t, "SIGNER-ONE")
	counterPKI := pki(t, false)
	tsa1PKI := pki(t, true)
	tsa1 := mockTSA(t, tsa1PKI)

	digest := sha256.Sum256(original)
	crl1 := makeSyntheticCRL(t, chain1.Inter, chain1.InterKey, 11)
	crls1 := [][]byte{
		makeOtherRevocationOCSP(t, chain1.Cert, chain1.Inter, chain1.InterKey),
		makeOtherRevocationOCSP(t, chain1.Inter, chain1.Root, chain1.RootKey),
		makeOtherRevocationOCSP(t, counterPKI.Cert, counterPKI.Root, counterPKI.RootKey),
		makeOtherRevocationOCSP(t, tsa1PKI.Cert, tsa1PKI.Root, tsa1PKI.RootKey),
		crl1,
	}
	detached1 := detachedCMSCustom(t, digest[:], chain1.testPKI, tsa1.Token, true, []*x509.Certificate{chain1.Inter}, crls1, "")
	p7m1, e := attachCAdES(detached1, original)
	if e != nil {
		t.Fatal(e)
	}
	v1, e := Verify(ctx, p7m1, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil || v1.Outcome != "valid" {
		t.Fatalf("initial p7m invalid: %v %+v", e, v1)
	}
	p7m1, e = counterSignature(ctx, p7m1, v1.Signatures[0].ID, counterPKI.Cert, func(_ context.Context, d []byte) ([]byte, error) {
		return rsa.SignPKCS1v15(rand.Reader, counterPKI.Key, crypto.SHA256, d)
	}, tsa1.Token)
	if e != nil {
		t.Fatal(e)
	}

	before, e := Verify(ctx, p7m1, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil || before.Outcome != "valid" || len(before.Signatures) != 1 || len(before.Signatures[0].CounterSignatures) != 1 {
		t.Fatalf("preflight p7m invalid: %v %+v", e, before)
	}

	// Cosign via CLI using a second distinct 3-level PKI + TSA, with OCSP and CRL returned by ARSS.
	c, f, dir := integrationCLI(t)
	chain2 := makeChainPKI(t, "SIGNER-TWO")
	tsa2PKI := pki(t, true)
	f.signer = chain2.testPKI
	f.extraCerts = []*x509.Certificate{chain2.Inter}
	crl2 := makeSyntheticCRL(t, chain2.Inter, chain2.InterKey, 22)
	f.extraCRLs = [][]byte{
		makeOtherRevocationOCSP(t, chain2.Cert, chain2.Inter, chain2.InterKey),
		makeOtherRevocationOCSP(t, chain2.Inter, chain2.Root, chain2.RootKey),
		makeOtherRevocationOCSP(t, tsa2PKI.Cert, tsa2PKI.Root, tsa2PKI.RootKey),
		crl2,
	}
	f.tsa = mockTSA(t, tsa2PKI)

	inPath := filepath.Join(dir, "contract.pdf.p7m")
	if e := os.WriteFile(inPath, p7m1, 0o600); e != nil {
		t.Fatal(e)
	}
	if e := executeOperation(c, "cosign", "--format", "cades", "--timestamp", "required", inPath); e != nil {
		t.Fatal(safeError(e))
	}

	if f.calls["pkcs7signhash"] != 1 || f.calls["addpkcs7sign"] != 0 || f.calls["pkcs7signV2"] != 0 {
		t.Fatalf("cosign must use pkcs7signhash only, got %v", f.calls)
	}
	assertPayloadNeverSent(t, f.requests, digest[:], original, p7m1)

	outPath := filepath.Join(dir, "contract.pdf.cosigned.p7m")
	cosigned, e := os.ReadFile(outPath)
	if e != nil {
		t.Fatal(e)
	}
	after, e := Verify(ctx, cosigned, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil || after.Outcome != "valid" || len(after.Signatures) != 2 {
		t.Fatalf("cosigned integrity failed: %v %+v", e, after)
	}
	if !preservesSignatures(before.Signatures, after.Signatures) {
		t.Fatal("existing signature, countersignature or timestamps were altered")
	}
	sd, e := parseCMS(cosigned)
	if e != nil {
		t.Fatal(e)
	}
	if sd.Version != 5 {
		t.Fatalf("CMS v5 not preserved: got v%d", sd.Version)
	}
	if len(sd.Digests) != 1 {
		t.Fatalf("duplicate digestAlgorithms after cosign: %d", len(sd.Digests))
	}
	if len(embeddedOCSP(sd)) != 7 || !bytes.Contains(sd.CRLs.Bytes, crl1) || !bytes.Contains(sd.CRLs.Bytes, crl2) {
		t.Fatalf("revocation evidence incomplete after cosign: ocsps=%d", len(embeddedOCSP(sd)))
	}
	assertDERSetOrdered(t, "certificates", sd.Certificates.Bytes)
	assertDERSetOrdered(t, "crls", sd.CRLs.Bytes)

	// Verify UnsignedAttributes of every signer (including the signer with both timestamp & countersignature) are DER-sorted.
	for idx, si := range sd.Signers {
		if len(si.Unsigned) > 1 {
			wire, e := asn1.MarshalWithParams(si.Unsigned, "tag:1")
			if e != nil {
				t.Fatal(e)
			}
			var wrapper asn1.RawValue
			asn1.Unmarshal(wire, &wrapper)
			assertDERSetOrdered(t, "unsignedAttrs", wrapper.Bytes)
		} else if len(si.Unsigned) == 0 {
			t.Fatalf("signer %d unexpectedly missing unsigned attrs", idx)
		}
	}

	extracted, e := contentBytes(sd)
	if e != nil || !bytes.Equal(extracted, original) {
		t.Fatal("eContent altered by cosign")
	}

	// Trusted verification directly on the published cosigned .p7m without post-hoc modification.
	roots := x509.NewCertPool()
	roots.AddCert(chain1.Root)
	roots.AddCert(chain2.Root)
	roots.AddCert(counterPKI.Root)
	roots.AddCert(tsa1PKI.Root)
	roots.AddCert(tsa2PKI.Root)
	trusted, e := Verify(ctx, cosigned, VerifyOptions{Policy: "trusted", Offline: true, Roots: roots})
	if e != nil || trusted.Outcome != "valid" {
		t.Fatalf("trusted cosign verification on published file failed: %v %+v", e, trusted)
	}
}

func TestLocalCAdESCosignOverBERAndEmptyContent(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		data []byte
		ber  bool
	}{
		{"BER existing envelope", []byte("existing BER content"), true},
		{"empty existing envelope", []byte{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p1 := pki(t, false)
			d := sha256.Sum256(tc.data)
			det1 := detachedCMSOpts(t, d[:], p1, nil, true, nil)
			existing, e := attachCAdES(det1, tc.data)
			if e != nil {
				t.Fatal(e)
			}
			if tc.ber {
				existing = toIndefinite(t, existing)
			}
			c, f, dir := integrationCLI(t)
			inPath := filepath.Join(dir, "in.p7m")
			os.WriteFile(inPath, existing, 0o600)
			if e := executeOperation(c, "cosign", "--format", "cades", inPath); e != nil {
				t.Fatal(safeError(e))
			}
			assertPayloadNeverSent(t, f.requests, d[:], tc.data, existing)
			out, e := os.ReadFile(filepath.Join(dir, "in.cosigned.p7m"))
			if e != nil {
				t.Fatal(e)
			}
			v, e := Verify(ctx, out, VerifyOptions{Policy: "integrity", Offline: true})
			if e != nil || v.Outcome != "valid" || len(v.Signatures) != 2 {
				t.Fatalf("cosign failed: %v %+v", e, v)
			}
			sd, _ := parseCMS(out)
			got, e := contentBytes(sd)
			if e != nil || !bytes.Equal(got, tc.data) {
				t.Fatalf("content mismatch: got %x want %x err=%v", got, tc.data, e)
			}
		})
	}
}

func TestLocalCAdESCosignMergesDistinctDigestAlgorithms(t *testing.T) {
	ctx := context.Background()
	data := []byte("multi-digest cosign payload")
	p1 := pki(t, false)
	sd1, e := pkcs7.NewSignedData(data)
	if e != nil {
		t.Fatal(e)
	}
	sd1.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA384)
	binding, _ := signingCertAttribute(p1.Cert)
	var rawVal asn1.RawValue
	asn1.Unmarshal(binding.Value.Bytes, &rawVal)
	if e := sd1.AddSigner(p1.Cert, p1.Key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{{Type: oidSigningCertV2, Value: rawVal}}}); e != nil {
		t.Fatal(e)
	}
	existing, e := sd1.Finish()
	if e != nil {
		t.Fatal(e)
	}

	p2 := pki(t, false)
	digest := sha256.Sum256(data)
	detached2 := detachedCMSOpts(t, digest[:], p2, nil, true, nil)

	merged, e := mergeCAdES(existing, detached2)
	if e != nil {
		t.Fatal(e)
	}
	sd, e := parseCMS(merged)
	if e != nil {
		t.Fatal(e)
	}
	if len(sd.Digests) != 2 || sd.Version != 1 {
		t.Fatalf("expected 2 distinct digestAlgorithms and v1, got digests=%d v=%d", len(sd.Digests), sd.Version)
	}
	v, e := Verify(ctx, merged, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil || v.Outcome != "valid" || len(v.Signatures) != 2 {
		t.Fatalf("merged multi-digest verification failed: %v %+v", e, v)
	}
}

func TestLocalCAdESBERAndTimestampModes(t *testing.T) {
	// BER indefinite-length response from ARSS must be normalized to clean DER.
	c, f, dir := integrationCLI(t)
	f.cmsDefect = "ber"
	path := filepath.Join(dir, "ber.txt")
	os.WriteFile(path, []byte("ber test payload"), 0o600)
	if e := executeOperation(c, "sign", "--format", "cades", "--timestamp", "required", path); e != nil {
		t.Fatal(safeError(e))
	}
	out, e := os.ReadFile(path + ".p7m")
	if e != nil {
		t.Fatal(e)
	}
	if v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity", Offline: true}); e != nil || v.Outcome != "valid" || len(v.Signatures[0].Timestamps) != 1 {
		t.Fatalf("BER CAdES verification failed: %v %+v", e, v)
	}

	// Without an account-level mark: --timestamp auto produces CAdES-B-B.
	c, f, dir = integrationCLI(t)
	f.noTimestamp = true
	pAuto := filepath.Join(dir, "auto.txt")
	os.WriteFile(pAuto, []byte("cades-b-b"), 0o600)
	if e := executeOperation(c, "sign", "--format", "cades", "--timestamp", "auto", pAuto); e != nil {
		t.Fatal(safeError(e))
	}
	bAuto, _ := os.ReadFile(pAuto + ".p7m")
	if v, e := Verify(context.Background(), bAuto, VerifyOptions{Policy: "integrity", Offline: true}); e != nil || v.Outcome != "valid" || !v.Signatures[0].CAdES || len(v.Signatures[0].Timestamps) != 0 {
		t.Fatalf("CAdES-B-B verification failed: %v %+v", e, v)
	}

	// --timestamp required when mark is missing after issuance: exit 4, issued_not_saved, outcome unknown, --keep-unverified saves artifact.
	c, f, dir = integrationCLI(t)
	f.noTimestamp = true
	pReq := filepath.Join(dir, "req.txt")
	os.WriteFile(pReq, []byte("needs-mark"), 0o600)
	e = executeOperation(c, "sign", "--format", "cades", "--timestamp", "required", "--keep-unverified", pReq)
	var report Report
	json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report)
	if ExitCode(e) != 4 || len(report.Results) != 1 || report.Results[0].Outcome != "unknown" || report.Results[0].ErrorKind != "issued_not_saved" || len(report.Results[0].Warnings) == 0 {
		t.Fatalf("expected issued_not_saved exit 4, got exit=%d err=%v results=%+v", ExitCode(e), e, report.Results)
	}
	if _, statErr := os.Stat(pReq + ".p7m"); !os.IsNotExist(statErr) {
		t.Fatal("output published despite missing required timestamp")
	}
	if _, statErr := os.Stat(pReq + ".p7m.unverified"); statErr != nil {
		t.Fatal("--keep-unverified did not save artifact:", statErr)
	}

	// --timestamp off stays rejected before any SOAP call.
	c, f, dir = integrationCLI(t)
	pOff := filepath.Join(dir, "off.txt")
	os.WriteFile(pOff, []byte("off"), 0o600)
	if e := executeOperation(c, "sign", "--format", "cades", "--timestamp", "off", pOff); ExitCode(e) != 8 || len(f.calls) != 0 {
		t.Fatalf("expected exit 8 with zero SOAP calls, got %v calls=%v", e, f.calls)
	}
}

// Once Aruba has signed, any local assembly or validation defect must report
// outcome=unknown, error_kind=issued_not_saved, exit 4 (outranking partial
// batch and lost manifest), stop the batch even under --continue-on-error, and
// preserve the raw CMS under --keep-unverified.
func TestLocalCAdESPostSignFailureIsIssuedNotSaved(t *testing.T) {
	defects := []struct {
		defect, want string
	}{
		{"digest", "non copre"},
		{"attached", "detached"},
		{"no_binding", "signingCertificateV2"},
		{"bad_issuer_serial", "issuerSerial"},
		{"issuer_serial_extra_gn", "issuerSerial"},
		{"issuer_serial_trailing_field", "issuerSerial"},
		{"issuer_serial_empty_dirname_second_ref", "directoryName"},
		{"issuer_serial_empty_rdn_second_ref", "directoryName"},
		{"issuer_serial_atv_extra_field_second_ref", "directoryName"},
		{"no_signing_time", "signingTime"},
		{"bad_signing_time", "signingTime"},
		{"generalized_signing_time", "UTCTime"},
		{"utctime_no_seconds", "YYMMDDHHMMSSZ"},
		{"utctime_with_offset", "YYMMDDHHMMSSZ"},
		{"generalized_fractional", "YYYYMMDDHHMMSSZ"},
		{"multi_signing_time", "signingTime"},
		{"wrong_digest_alg", "SHA-256"},
		{"bad_signer_version", "SignerInfo"},
	}
	for _, op := range []string{"sign", "cosign"} {
		for _, tc := range defects {
			t.Run(op+"/"+tc.defect, func(t *testing.T) {
				c, f, dir := integrationCLI(t)
				f.cmsDefect = tc.defect
				inPath := filepath.Join(dir, "doc.txt")
				wantOut := inPath + ".p7m"
				if op == "sign" {
					os.WriteFile(inPath, []byte("reject defective CMS"), 0o600)
				} else {
					inPath = filepath.Join(dir, "doc.p7m")
					wantOut = filepath.Join(dir, "doc.cosigned.p7m")
					p1 := pki(t, false)
					d := sha256.Sum256([]byte("reject defective cosign"))
					det := detachedCMSOpts(t, d[:], p1, nil, true, nil)
					existing, e := attachCAdES(det, []byte("reject defective cosign"))
					if e != nil {
						t.Fatal(e)
					}
					os.WriteFile(inPath, existing, 0o600)
				}
				e := executeOperation(c, op, "--format", "cades", "--keep-unverified", inPath)
				var report Report
				if je := json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report); je != nil || len(report.Results) != 1 {
					t.Fatalf("missing report: %v %s", je, c.Out)
				}
				r := report.Results[0]
				if ExitCode(e) != 4 || r.Outcome != "unknown" || r.ErrorKind != "issued_not_saved" || len(r.Warnings) == 0 || !strings.Contains(r.Error, tc.want) {
					t.Fatalf("op=%s defect=%s exit=%d err=%v result=%+v", op, tc.defect, ExitCode(e), e, r)
				}
				if f.calls["pkcs7signhash"] != 1 {
					t.Fatalf("signing must not retry: %v", f.calls)
				}
				if _, statErr := os.Stat(wantOut); !os.IsNotExist(statErr) {
					t.Fatal("defective output published normally")
				}
				rawUnverified, readErr := os.ReadFile(wantOut + ".unverified")
				if readErr != nil || len(rawUnverified) == 0 {
					t.Fatalf("raw CMS not preserved under --keep-unverified: %v", readErr)
				}
			})
		}
	}

	// Batch with --continue-on-error and unwritable manifest: stops on
	// issued_not_saved so remaining files are not_attempted, exit 4 outranks 7.
	t.Run("batch-stops-and-exit-4-dominates", func(t *testing.T) {
		c, f, dir := integrationCLI(t)
		f.cmsDefect = "no_binding"
		logs := filepath.Join(dir, "logs")
		os.Mkdir(logs, 0o700)
		c.clientFactory = func(string) (*SOAPClient, error) {
			os.Remove(logs) // manifest becomes unwritable
			return f.client(), nil
		}
		var paths []string
		for _, n := range []string{"a.txt", "b.txt", "c.txt"} {
			p := filepath.Join(dir, n)
			os.WriteFile(p, []byte(n), 0o600)
			paths = append(paths, p)
		}
		e := executeOperation(c, "sign", append([]string{"--format", "cades", "--continue-on-error", "--keep-unverified", "--manifest", filepath.Join(logs, "m.json")}, paths...)...)
		var report Report
		if je := json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report); je != nil || len(report.Results) != 3 {
			t.Fatalf("report: %v %s", je, c.Out)
		}
		if ExitCode(e) != 4 {
			t.Fatalf("want exit 4, got %d (%v)", ExitCode(e), e)
		}
		if f.calls["pkcs7signhash"] != 1 {
			t.Fatalf("systematic issued_not_saved must stop batch after 1 call, got %v", f.calls)
		}
		if report.Results[0].Outcome != "unknown" || report.Results[0].ErrorKind != "issued_not_saved" || report.Results[1].Outcome != "not_attempted" || report.Results[2].Outcome != "not_attempted" {
			t.Fatalf("unexpected batch results: %+v", report.Results)
		}
	})

	// SignPKCS7Hash itself refuses any payload that is not a 32-byte SHA-256 digest.
	s := &SOAPClient{Endpoint: DefaultEndpoint}
	if _, e := s.SignPKCS7Hash(context.Background(), []byte("raw document must never be sent"), Credentials{}, "AS0", "123456", "", false); ExitCode(e) != 2 {
		t.Fatalf("SignPKCS7Hash accepted non-32-byte input: %v", e)
	}
}

// Crafted existing .p7m containers (non-minimal ASN.1 tag in crls [1] or
// already at the 64-signer limit) must fail in preflight BEFORE any remote
// signing call or OTP use.
func TestLocalCAdESCosignPreflightBlocksBeforeRemoteCall(t *testing.T) {
	t.Run("non-minimal-tag-in-crls", func(t *testing.T) {
		p := pki(t, false)
		d := sha256.Sum256([]byte("crafted"))
		det := detachedCMSOpts(t, d[:], p, nil, true, nil)
		base, e := attachCAdES(det, []byte("crafted"))
		if e != nil {
			t.Fatal(e)
		}
		sd, _ := parseCMS(base)
		// Non-minimal long-form tag (1f 05 00): encoding/asn1 rejects it during mergeASN1Set.
		sd.CRLs = asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: []byte{0x1f, 0x05, 0x00}}
		crafted, e := encodeCMS(sd)
		if e != nil {
			t.Fatal(e)
		}
		c, f, dir := integrationCLI(t)
		inPath := filepath.Join(dir, "crafted.p7m")
		os.WriteFile(inPath, crafted, 0o600)
		if e := executeOperation(c, "cosign", "--format", "cades", inPath); ExitCode(e) != 5 || errorKind(e) != "cms" || len(f.calls) != 0 {
			t.Fatalf("crafted .p7m must fail in preflight with kind=cms and 0 SOAP calls: err=%v kind=%s calls=%v", e, errorKind(e), f.calls)
		}
	})

	t.Run("64-signers-limit-in-preflight", func(t *testing.T) {
		p := pki(t, false)
		data := []byte("sixty-four")
		d := sha256.Sum256(data)
		det := detachedCMSOpts(t, d[:], p, nil, true, nil)
		base, e := attachCAdES(det, data)
		if e != nil {
			t.Fatal(e)
		}
		sd, _ := parseCMS(base)
		one := sd.Signers[0]
		sd.Signers = make([]cmsSigner, 64)
		for i := range sd.Signers {
			sd.Signers[i] = one
		}
		full64, e := encodeCMS(sd)
		if e != nil {
			t.Fatal(e)
		}
		for _, dry := range []bool{true, false} {
			c, f, dir := integrationCLI(t)
			inPath := filepath.Join(dir, "full64.p7m")
			os.WriteFile(inPath, full64, 0o600)
			args := []string{"--format", "cades", inPath}
			if dry {
				args = append([]string{"--dry-run"}, args...)
			}
			if e := executeOperation(c, "cosign", args...); ExitCode(e) != 5 || errorKind(e) != "depth" || len(f.calls) != 0 {
				t.Fatalf("dry=%v expected exit 5 kind=depth and 0 calls, got %v kind=%s calls=%v", dry, e, errorKind(e), f.calls)
			}
		}
	})

	t.Run("issuer-serial-collision-existing", func(t *testing.T) {
		chain := makeChainPKI(t, "COLLIDE-EXIST")
		// Issue a distinct decoy certificate with the exact same issuer and serial number.
		decoyKey, _ := rsa.GenerateKey(rand.Reader, 2048)
		decoyTmpl := &x509.Certificate{
			SerialNumber: chain.Cert.SerialNumber,
			Subject:      pkix.Name{CommonName: "AAAA DECOY"},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			NotBefore:    chain.Cert.NotBefore,
			NotAfter:     chain.Cert.NotAfter,
		}
		decoyDER, e := x509.CreateCertificate(rand.Reader, decoyTmpl, chain.Inter, &decoyKey.PublicKey, chain.InterKey)
		if e != nil {
			t.Fatal(e)
		}
		decoyCert, _ := x509.ParseCertificate(decoyDER)
		data := []byte("collision existing")
		d := sha256.Sum256(data)
		det := detachedCMSOpts(t, d[:], chain.testPKI, nil, true, []*x509.Certificate{chain.Inter, decoyCert})
		p7m, e := attachCAdES(det, data)
		if e != nil {
			t.Fatal(e)
		}
		c, f, dir := integrationCLI(t)
		inPath := filepath.Join(dir, "collide.p7m")
		os.WriteFile(inPath, p7m, 0o600)
		if e := executeOperation(c, "cosign", "--format", "cades", inPath); ExitCode(e) != 5 || errorKind(e) != "certificate" || len(f.calls) != 0 {
			t.Fatalf("expected preflight exit 5 kind=certificate and 0 calls, got %v kind=%s calls=%v", e, errorKind(e), f.calls)
		}
	})

	t.Run("issuer-serial-collision-cosigner-decoy", func(t *testing.T) {
		p1 := pki(t, false)
		c, f, dir := integrationCLI(t)
		victim := f.signer
		// Craft a decoy certificate with the victim cosigner's exact issuer DN and serial.
		decoyKey, _ := rsa.GenerateKey(rand.Reader, 2048)
		decoyTmpl := &x509.Certificate{
			SerialNumber: victim.Cert.SerialNumber,
			Subject:      pkix.Name{CommonName: "AAAA VICTIM DECOY"},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			NotBefore:    victim.Cert.NotBefore,
			NotAfter:     victim.Cert.NotAfter,
		}
		decoyDER, e := x509.CreateCertificate(rand.Reader, decoyTmpl, victim.Root, &decoyKey.PublicKey, victim.RootKey)
		if e != nil {
			t.Fatal(e)
		}
		decoyCert, _ := x509.ParseCertificate(decoyDER)
		data := []byte("victim decoy")
		d := sha256.Sum256(data)
		det := detachedCMSOpts(t, d[:], p1, nil, true, []*x509.Certificate{decoyCert})
		p7m, e := attachCAdES(det, data)
		if e != nil {
			t.Fatal(e)
		}
		inPath := filepath.Join(dir, "decoy.p7m")
		os.WriteFile(inPath, p7m, 0o600)
		e = executeOperation(c, "cosign", "--format", "cades", inPath)
		if ExitCode(e) != 5 || errorKind(e) != "certificate" || f.calls["pkcs7signhash"] != 0 || f.calls["opensession"] != 0 {
			t.Fatalf("decoy collision must fail before OTP/signing: err=%v kind=%s calls=%v", e, errorKind(e), f.calls)
		}
		// Same protection for countersign.
		c2, f2, _ := integrationCLI(t)
		f2.signer = victim
		e = executeOperation(c2, "countersign", "--all-signatures", inPath)
		if ExitCode(e) != 5 || errorKind(e) != "certificate" || f2.calls["signhash"] != 0 || f2.calls["opensession"] != 0 {
			t.Fatalf("countersign decoy collision must fail before OTP/signing: err=%v kind=%s calls=%v", e, errorKind(e), f2.calls)
		}
	})

	t.Run("asn1-object-budget-headroom", func(t *testing.T) {
		p := pki(t, false)
		data := []byte("budget test")
		d := sha256.Sum256(data)
		det := detachedCMSOpts(t, d[:], p, nil, true, nil)
		base, e := attachCAdES(det, data)
		if e != nil {
			t.Fatal(e)
		}
		sd, _ := parseCMS(base)
		// Add ~99,000 tiny ASN.1 NULL values inside an unsigned attribute so input
		// parses under 100,000 objects, leaving no headroom for a new SignerInfo.
		nulls := bytes.Repeat([]byte{0x05, 0x00}, 98_500)
		sd.Signers[0].Unsigned = append(sd.Signers[0].Unsigned, rawAttr(asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6}, nulls))
		huge, e := encodeCMS(sd)
		if e != nil {
			t.Fatal(e)
		}
		c, f, dir := integrationCLI(t)
		inPath := filepath.Join(dir, "huge.p7m")
		os.WriteFile(inPath, huge, 0o600)
		if e := executeOperation(c, "cosign", "--format", "cades", inPath); ExitCode(e) != 5 || errorKind(e) != "ber" || len(f.calls) != 0 {
			t.Fatalf("near-budget .p7m must fail in preflight with kind=ber and 0 SOAP calls: err=%v kind=%s calls=%v", e, errorKind(e), f.calls)
		}
	})

	t.Run("archive-timestamp-lta-refused", func(t *testing.T) {
		for name, tc := range map[string]struct {
			oid    asn1.ObjectIdentifier
			nested bool
		}{
			"top-v1":     {oidArchiveTimestampV1, false},
			"nested-v1":  {oidArchiveTimestampV1, true},
			"top-v2":     {oidArchiveTimestampV2, false},
			"nested-v2":  {oidArchiveTimestampV2, true},
			"nested-v3":  {oidArchiveTimestampV3, true},
			"nested-ltv": {oidCAdESLTV, true},
		} {
			t.Run(name, func(t *testing.T) {
				ctx := context.Background()
				p := pki(t, false)
				data := []byte("lta envelope")
				d := sha256.Sum256(data)
				det := detachedCMSOpts(t, d[:], p, nil, true, nil)
				base, e := attachCAdES(det, data)
				if e != nil {
					t.Fatal(e)
				}
				sd, _ := parseCMS(base)
				ats, _ := asn1.Marshal([]byte("dummy-ats"))
				if tc.nested {
					cs, e := newCounter(ctx, sd.Signers[0].Signature, p.Cert, func(_ context.Context, h []byte) ([]byte, error) {
						return rsa.SignPKCS1v15(rand.Reader, p.Key, crypto.SHA256, h)
					}, nil)
					if e != nil {
						t.Fatal(e)
					}
					cs.Unsigned = append(cs.Unsigned, rawAttr(tc.oid, ats))
					b, _ := asn1.Marshal(cs)
					sd.Signers[0].Unsigned = append(sd.Signers[0].Unsigned, rawAttr(oidCounter, b))
				} else {
					sd.Signers[0].Unsigned = append(sd.Signers[0].Unsigned, rawAttr(tc.oid, ats))
				}
				lta, e := encodeCMS(sd)
				if e != nil {
					t.Fatal(e)
				}
				c, f, dir := integrationCLI(t)
				inPath := filepath.Join(dir, "lta.p7m")
				os.WriteFile(inPath, lta, 0o600)
				if e := executeOperation(c, "cosign", "--format", "cades", inPath); ExitCode(e) != 8 || errorKind(e) != "cades_lta" || len(f.calls) != 0 {
					t.Fatalf("%s: LTA .p7m must exit 8 kind=cades_lta with 0 SOAP calls: err=%v kind=%s calls=%v", name, e, errorKind(e), f.calls)
				}
			})
		}
	})
}

// Multiple id-countersignature unsigned attributes must all be verified and
// accumulated (RFC 5652 §11.4): an invalid countersignature followed by a
// valid one must still fail, and two valid ones must both be reported in
// either order.
func TestVerifyMultipleCountersignatureAttributes(t *testing.T) {
	ctx := context.Background()
	p := pki(t, false)
	c1 := pki(t, false)
	c2 := pki(t, false)
	data := []byte("multi countersig attributes")
	d := sha256.Sum256(data)
	det := detachedCMSOpts(t, d[:], p, nil, true, nil)
	base, e := attachCAdES(det, data)
	if e != nil {
		t.Fatal(e)
	}
	sd, _ := parseCMS(base)
	valid1, e := newCounter(ctx, sd.Signers[0].Signature, c1.Cert, func(_ context.Context, h []byte) ([]byte, error) {
		return rsa.SignPKCS1v15(rand.Reader, c1.Key, crypto.SHA256, h)
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	valid2, e := newCounter(ctx, sd.Signers[0].Signature, c2.Cert, func(_ context.Context, h []byte) ([]byte, error) {
		return rsa.SignPKCS1v15(rand.Reader, c2.Key, crypto.SHA256, h)
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	invalid := valid1
	invalid.Signature = bytes.Clone(valid1.Signature)
	invalid.Signature[0] ^= 0xff

	b1, _ := asn1.Marshal(valid1)
	b2, _ := asn1.Marshal(valid2)
	bBad, _ := asn1.Marshal(invalid)

	// 1. Invalid countersignature followed by valid countersignature -> invalid!
	sdBad := sd
	sdBad.Signers = []cmsSigner{sd.Signers[0]}
	sdBad.Signers[0].Unsigned = []cmsAttribute{rawAttr(oidCounter, bBad), rawAttr(oidCounter, b2)}
	appendCertificate(&sdBad, c1.Cert)
	appendCertificate(&sdBad, c2.Cert)
	wireBad, e := encodeCMS(sdBad)
	if e != nil {
		t.Fatal(e)
	}
	vBad, e := Verify(ctx, wireBad, VerifyOptions{Policy: "integrity", Offline: true})
	if e == nil && vBad.Outcome == "valid" {
		t.Fatalf("invalid countersignature hidden by later valid attribute: %+v", vBad)
	}

	// 2. Two valid countersignature attributes in both orders -> both reported!
	for name, pair := range map[string][]cmsAttribute{
		"1-then-2": {rawAttr(oidCounter, b1), rawAttr(oidCounter, b2)},
		"2-then-1": {rawAttr(oidCounter, b2), rawAttr(oidCounter, b1)},
	} {
		t.Run(name, func(t *testing.T) {
			sdBoth := sd
			sdBoth.Signers = []cmsSigner{sd.Signers[0]}
			sdBoth.Signers[0].Unsigned = pair
			appendCertificate(&sdBoth, c1.Cert)
			appendCertificate(&sdBoth, c2.Cert)
			wire, e := encodeCMS(sdBoth)
			if e != nil {
				t.Fatal(e)
			}
			v, e := Verify(ctx, wire, VerifyOptions{Policy: "integrity", Offline: true})
			if e != nil || v.Outcome != "valid" || len(v.Signatures[0].CounterSignatures) != 2 {
				t.Fatalf("%s: want 2 valid countersignatures, got err=%v %+v", name, e, v)
			}
		})
	}
}

// Even if an existing .p7m omits one of its signers' digest algorithms from
// SignedData.digestAlgorithms, cosign must populate digestAlgorithms from all
// SignerInfos so OpenSSL verifies every signer.
func TestLocalCAdESCosignRepairsMissingDigestAlgorithm(t *testing.T) {
	ctx := context.Background()
	data := []byte("repair missing digestAlgorithms")
	p1 := pki(t, false)
	sd1, e := pkcs7.NewSignedData(data)
	if e != nil {
		t.Fatal(e)
	}
	sd1.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA384)
	binding, _ := signingCertAttribute(p1.Cert)
	var rawVal asn1.RawValue
	asn1.Unmarshal(binding.Value.Bytes, &rawVal)
	if e := sd1.AddSigner(p1.Cert, p1.Key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{{Type: oidSigningCertV2, Value: rawVal}}}); e != nil {
		t.Fatal(e)
	}
	raw, e := sd1.Finish()
	if e != nil {
		t.Fatal(e)
	}
	// Strip SHA-384 from SignedData.digestAlgorithms, leaving only SHA-256.
	parsed, _ := parseCMS(raw)
	parsed.Digests = []pkix.AlgorithmIdentifier{{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}}
	incomplete, e := encodeCMS(parsed)
	if e != nil {
		t.Fatal(e)
	}

	p2 := pki(t, false)
	d := sha256.Sum256(data)
	det2 := detachedCMSOpts(t, d[:], p2, nil, true, nil)
	merged, e := mergeCAdES(incomplete, det2)
	if e != nil {
		t.Fatal(e)
	}
	outSD, _ := parseCMS(merged)
	if len(outSD.Digests) != 2 {
		t.Fatalf("expected SHA-384 and SHA-256 in digestAlgorithms, got %d", len(outSD.Digests))
	}
	if v, e := Verify(ctx, merged, VerifyOptions{Policy: "integrity", Offline: true}); e != nil || v.Outcome != "valid" || len(v.Signatures) != 2 {
		t.Fatalf("verify failed: %v %+v", e, v)
	}
	if openssl, e := exec.LookPath("openssl"); e == nil {
		dir := t.TempDir()
		p7mPath := filepath.Join(dir, "merged.p7m")
		os.WriteFile(p7mPath, merged, 0o600)
		cmd := exec.Command(openssl, "cms", "-verify", "-inform", "DER", "-noverify", "-in", p7mPath, "-out", filepath.Join(dir, "out.bin"))
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("openssl cms -verify failed after digest repair: %s (%v)", out, e)
		}
	}
}

// verifySigners must verify each SignerInfo in isolation so a second SignerInfo
// sharing the same signature value and serial number cannot ride on the first.
func TestVerifySignersIsolatesDuplicateSignatureAndSerial(t *testing.T) {
	p := pki(t, false)
	data := []byte("isolation test")
	d := sha256.Sum256(data)
	det := detachedCMSOpts(t, d[:], p, nil, true, nil)
	base, e := attachCAdES(det, data)
	if e != nil {
		t.Fatal(e)
	}
	sd, _ := parseCMS(base)
	tampered := sd.Signers[0]
	// Keep the exact same Signature and SerialNumber, but alter signingTime so the signature is invalid over the new SignedAttributes.
	var newAttrs []cmsAttribute
	for _, a := range tampered.Signed {
		if a.Type.Equal(pkcs7.OIDAttributeSigningTime) {
			a, _ = attr(pkcs7.OIDAttributeSigningTime, time.Now().UTC().Add(-10*time.Minute))
		}
		newAttrs = append(newAttrs, a)
	}
	sort.Slice(newAttrs, func(i, j int) bool {
		a, _ := asn1.Marshal(newAttrs[i])
		b, _ := asn1.Marshal(newAttrs[j])
		return bytes.Compare(a, b) < 0
	})
	tampered.Signed = newAttrs
	sd.Signers = append(sd.Signers, tampered)
	combined, e := encodeCMS(sd)
	if e != nil {
		t.Fatal(e)
	}
	v, e := Verify(context.Background(), combined, VerifyOptions{Policy: "integrity", Offline: true})
	if e == nil && v.Outcome == "valid" {
		t.Fatalf("tampered duplicate SignerInfo falsely verified: %+v", v)
	}
}

func TestDuplicateSignatureIDMatching(t *testing.T) {
	ts1 := TimestampReport{TokenSHA256: "aaa"}
	ts2 := TimestampReport{TokenSHA256: "bbb"}
	sUnmarked := SignatureReport{ID: "same-id", CertificateSHA256: "certA"}
	sMarked1 := SignatureReport{ID: "same-id", CertificateSHA256: "certA", Timestamps: []TimestampReport{ts1}}
	sMarked2 := SignatureReport{ID: "same-id", CertificateSHA256: "certA", Timestamps: []TimestampReport{ts2}}

	// Duplicate ID where existing was unmarked and newly added carries a timestamp:
	// the new signature is cleanly isolated regardless of SET order.
	added, ok := matchExistingSignatures([]SignatureReport{sUnmarked}, []SignatureReport{sMarked2, sUnmarked})
	if !ok || len(added) != 1 || len(added[0].Timestamps) != 1 || added[0].Timestamps[0].TokenSHA256 != "bbb" {
		t.Fatalf("expected marked duplicate to be identified as new: ok=%v added=%+v", ok, added)
	}

	// Duplicate ID where existing had ts1 and new has ts2: both preserved and new identified.
	added, ok = matchExistingSignatures([]SignatureReport{sMarked1}, []SignatureReport{sMarked1, sMarked2})
	if !ok || len(added) != 1 || added[0].Timestamps[0].TokenSHA256 != "bbb" {
		t.Fatalf("expected ts2 duplicate to be new: ok=%v added=%+v", ok, added)
	}

	// Two identical pre-existing signatures cannot both match a single entry in after.
	if preservesSignatures([]SignatureReport{sUnmarked, sUnmarked}, []SignatureReport{sUnmarked}) {
		t.Fatal("two existing signatures matched a single entry")
	}

	// Duplicate ID where one entry has countersignatures and one does not,
	// regardless of DER order in after.
	cs := SignatureReport{ID: "child-counter", CertificateSHA256: "certC"}
	sWithCounter := SignatureReport{ID: "same-id", CertificateSHA256: "certA", CounterSignatures: []SignatureReport{cs}}
	sNew := SignatureReport{ID: "new-id", CertificateSHA256: "certB"}
	for name, afterOrder := range map[string][]SignatureReport{
		"counter-first": {sWithCounter, sUnmarked, sNew},
		"plain-first":   {sUnmarked, sWithCounter, sNew},
		"new-middle":    {sWithCounter, sNew, sUnmarked},
	} {
		added, ok = matchExistingSignatures([]SignatureReport{sUnmarked, sWithCounter}, afterOrder)
		if !ok || len(added) != 1 || added[0].ID != "new-id" {
			t.Fatalf("%s: failed to match duplicate IDs with countersignature: ok=%v added=%+v", name, ok, added)
		}
	}

	// Nested timestamp difference: P{C} vs P{C+T} swapped must still match
	// (strict structural equality in Phase 1).
	pChildPlain := SignatureReport{ID: "parent-id", CounterSignatures: []SignatureReport{{ID: "child-id"}}}
	pChildMarked := SignatureReport{ID: "parent-id", CounterSignatures: []SignatureReport{{ID: "child-id", Timestamps: []TimestampReport{ts1}}}}
	if signatureEqual(pChildPlain, pChildMarked) {
		t.Fatal("signatureEqual must not equate different nested timestamp multisets")
	}
	added, ok = matchExistingSignatures([]SignatureReport{pChildPlain, pChildMarked}, []SignatureReport{pChildMarked, pChildPlain})
	if !ok || len(added) != 0 {
		t.Fatalf("swapped P{C}/P{C+T} failed to match: ok=%v added=%+v", ok, added)
	}

	// Multiset timestamp preservation: [T1, T1] is NOT preserved by [T1, T2].
	if preservesTimestamps([]TimestampReport{ts1, ts1}, []TimestampReport{ts1, ts2}) {
		t.Fatal("preservesTimestamps accepted [T1, T2] as preserving [T1, T1]")
	}
	if !preservesTimestamps([]TimestampReport{ts1, ts1}, []TimestampReport{ts1, ts2, ts1}) {
		t.Fatal("preservesTimestamps rejected [T1, T2, T1] for [T1, T1]")
	}
}

// Regression test for polynomial-time signature matching on crafted envelopes
// with many duplicate-ID signers carrying overlapping timestamp multisets in
// non-DER order (previously caused super-exponential backtracking).
func TestMatchExistingSignaturesPolynomialTime(t *testing.T) {
	// 1. Unit stress test: unmatchable 30 same-ID entries must finish immediately.
	t1 := TimestampReport{TokenSHA256: "tok1"}
	t2 := TimestampReport{TokenSHA256: "tok2"}
	var before, after []SignatureReport
	for i := 0; i < 15; i++ {
		before = append(before, SignatureReport{ID: "dup", Timestamps: []TimestampReport{t1, t1}})
		after = append(after, SignatureReport{ID: "dup", Timestamps: []TimestampReport{t1, t2}})
	}
	for i := 0; i < 15; i++ {
		before = append(before, SignatureReport{ID: "dup", Timestamps: []TimestampReport{t1, t2}})
		after = append(after, SignatureReport{ID: "dup", Timestamps: []TimestampReport{t1, t1}})
	}
	start := time.Now()
	if _, ok := matchExistingSignatures(before, after); !ok {
		t.Fatal("exact permutation of 30 duplicate-ID signers failed to match")
	}
	// Make it unmatchable (16 [T1,T1] vs 15 [T1,T1] + 15 [T1,T2]).
	unmatchBefore := append(append([]SignatureReport(nil), before...), SignatureReport{ID: "dup", Timestamps: []TimestampReport{t1, t1}})
	unmatchAfter := append(append([]SignatureReport(nil), after...), SignatureReport{ID: "dup", Timestamps: []TimestampReport{t1, t2}})
	if _, ok := matchExistingSignatures(unmatchBefore, unmatchAfter); ok {
		t.Fatal("unmatchable multiset falsely matched")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("duplicate-ID matching took too long: %s", elapsed)
	}

	// 1b. Deep nested same-ID binary tree permutation (32 × binary depth 6) must be fast.
	var makeTree func(depth int, mark bool) SignatureReport
	makeTree = func(depth int, mark bool) SignatureReport {
		s := SignatureReport{ID: "node"}
		if depth == 0 {
			if mark {
				s.Timestamps = []TimestampReport{t1}
			}
			return s
		}
		s.CounterSignatures = []SignatureReport{makeTree(depth-1, mark), makeTree(depth-1, !mark)}
		return s
	}
	var treeBefore, treeAfter []SignatureReport
	for i := 0; i < 32; i++ {
		treeBefore = append(treeBefore, makeTree(6, i%2 == 0))
	}
	for i := 31; i >= 0; i-- {
		treeAfter = append(treeAfter, treeBefore[i])
	}
	nestedStart := time.Now()
	if added, ok := matchExistingSignatures(treeBefore, treeAfter); !ok || len(added) != 0 {
		t.Fatalf("nested tree permutation failed: ok=%v added=%d", ok, len(added))
	}
	if elapsed := time.Since(nestedStart); elapsed > 500*time.Millisecond {
		t.Fatalf("nested tree matching too slow: %s", elapsed)
	}

	// 2. End-to-end cosign & countersign on a crafted 21-signer non-DER envelope.
	ctx := context.Background()
	p := pki(t, false)
	honest := pki(t, false)
	tsa1 := mockTSA(t, pki(t, true))
	tsa2 := mockTSA(t, pki(t, true))
	data := []byte("crafted polynomial matching test")
	d := sha256.Sum256(data)
	detP := detachedCMSOpts(t, d[:], p, nil, true, nil)
	detH := detachedCMSOpts(t, d[:], honest, nil, true, nil)
	base, e := attachCAdES(detP, data)
	if e != nil {
		t.Fatal(e)
	}
	sd, _ := parseCMS(base)
	hSD, _ := parseCMS(detH)
	tok1, e := tsa1.Token(ctx, sd.Signers[0].Signature)
	if e != nil {
		t.Fatal(e)
	}
	tok2, e := tsa2.Token(ctx, sd.Signers[0].Signature)
	if e != nil {
		t.Fatal(e)
	}
	dupA := sd.Signers[0]
	dupA.Unsigned = []cmsAttribute{rawAttr(oidTimestamp, tok1), rawAttr(oidTimestamp, tok1)}
	dupB := sd.Signers[0]
	dupB.Unsigned = []cmsAttribute{rawAttr(oidTimestamp, tok1), rawAttr(oidTimestamp, tok2)}
	sd.Signers = nil
	for i := 0; i < 10; i++ {
		sd.Signers = append(sd.Signers, dupA)
	}
	for i := 0; i < 10; i++ {
		sd.Signers = append(sd.Signers, dupB)
	}
	sd.Signers = append(sd.Signers, hSD.Signers[0])
	appendCertificate(&sd, honest.Cert)
	crafted, e := encodeCMS(sd)
	if e != nil {
		t.Fatal(e)
	}

	t0 := time.Now()
	if _, e := prepareCosignCAdES(ctx, crafted); e != nil {
		t.Fatal(safeError(e))
	}
	c, _, dir := integrationCLI(t)
	inPath := filepath.Join(dir, "crafted.p7m")
	os.WriteFile(inPath, crafted, 0o600)
	v, e := Verify(ctx, crafted, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil {
		t.Fatal(e)
	}
	var honestID string
	for _, s := range v.Signatures {
		if s.CertificateSHA256 == fingerprint(honest.Cert.Raw) {
			honestID = s.ID
		}
	}
	if e := executeOperation(c, "countersign", "--signature", honestID, inPath); e != nil {
		t.Fatal(safeError(e))
	}
	if elapsed := time.Since(t0); elapsed > 10*time.Second {
		t.Fatalf("crafted 21-signer cosign/countersign too slow: %s", elapsed)
	}
}

func TestLocalCAdESOpenSSLInteroperability(t *testing.T) {
	openssl, e := exec.LookPath("openssl")
	if e != nil {
		t.Skip("OpenSSL unavailable")
	}

	writePEM := func(path string, certs ...*x509.Certificate) {
		var buf bytes.Buffer
		for _, c := range certs {
			pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		}
		if e := os.WriteFile(path, buf.Bytes(), 0o600); e != nil {
			t.Fatal(e)
		}
	}
	verifyOpenSSL := func(t *testing.T, p7mPath, caPath string, wantContent []byte) {
		t.Helper()
		extractedPath := filepath.Join(t.TempDir(), "extracted.bin")
		cmd := exec.Command(openssl, "cms", "-verify", "-inform", "DER", "-in", p7mPath, "-CAfile", caPath, "-out", extractedPath)
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("openssl cms -verify failed: %s (%v)", out, e)
		}
		got, e := os.ReadFile(extractedPath)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(got, wantContent) {
			t.Fatalf("openssl extracted content mismatch: got %x want %x", got, wantContent)
		}
	}

	chain1 := makeChainPKI(t, "OPENSSL-ONE")
	chain2 := makeChainPKI(t, "OPENSSL-TWO")
	tsaPKI := pki(t, true)
	tsa := mockTSA(t, tsaPKI)

	// 1. sign --format cades --timestamp required (text, binary with NUL, empty, and BER response)
	for _, tc := range []struct {
		name      string
		data      []byte
		cmsDefect string
	}{
		{"text", []byte("OpenSSL interoperability document\n"), ""},
		{"binary-nul", []byte{0x00, 0x01, 0x02, 0xfe, 0xff, 0x00}, ""},
		{"empty", []byte{}, ""},
		{"ber-normalized", []byte("from BER response"), "ber"},
	} {
		t.Run("sign/"+tc.name, func(t *testing.T) {
			c, f, dir := integrationCLI(t)
			f.signer = chain1.testPKI
			f.extraCerts = []*x509.Certificate{chain1.Inter}
			f.tsa = tsa
			f.cmsDefect = tc.cmsDefect

			inPath := filepath.Join(dir, "doc.bin")
			os.WriteFile(inPath, tc.data, 0o600)
			if e := executeOperation(c, "sign", "--format", "cades", "--timestamp", "required", inPath); e != nil {
				t.Fatal(safeError(e))
			}
			caPath := filepath.Join(dir, "roots.pem")
			writePEM(caPath, chain1.Root)
			p7mPath := inPath + ".p7m"
			verifyOpenSSL(t, p7mPath, caPath, tc.data)

			// Verify embedded RFC 3161 signatureTimeStampToken with `openssl ts -verify`.
			rawP7M, _ := os.ReadFile(p7mPath)
			sd, e := parseCMS(rawP7M)
			if e != nil {
				t.Fatal(e)
			}
			var tokBytes []byte
			for _, a := range sd.Signers[0].Unsigned {
				if a.Type.Equal(oidTimestamp) {
					tokBytes = a.Value.Bytes
				}
			}
			if len(tokBytes) == 0 {
				t.Fatal("missing id-aa-signatureTimeStampToken")
			}
			var tokRaw asn1.RawValue
			asn1.Unmarshal(tokBytes, &tokRaw)
			tsr, e := asn1.Marshal(struct {
				Status struct{ Value int }
				Token  asn1.RawValue
			}{Token: tokRaw})
			if e != nil {
				t.Fatal(e)
			}
			tsrPath := filepath.Join(dir, "sig.tsr")
			sigPath := filepath.Join(dir, "sig.bin")
			tsaCAPath := filepath.Join(dir, "tsa-root.pem")
			os.WriteFile(tsrPath, tsr, 0o600)
			os.WriteFile(sigPath, sd.Signers[0].Signature, 0o600)
			writePEM(tsaCAPath, tsaPKI.Root)
			cmd := exec.Command(openssl, "ts", "-verify", "-in", tsrPath, "-data", sigPath, "-CAfile", tsaCAPath)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("openssl ts -verify failed: %s (%v)", out, e)
			}
		})
	}

	// 2. cosign --format cades --timestamp required (two different CAs + intermediates) + countersign
	t.Run("cosign-and-countersign", func(t *testing.T) {
		doc := []byte("Dual-signed CAdES payload for OpenSSL verification\n")
		c1, f1, dir := integrationCLI(t)
		f1.signer = chain1.testPKI
		f1.extraCerts = []*x509.Certificate{chain1.Inter}
		f1.tsa = tsa
		inPath := filepath.Join(dir, "doc.txt")
		os.WriteFile(inPath, doc, 0o600)
		if e := executeOperation(c1, "sign", "--format", "cades", "--timestamp", "required", inPath); e != nil {
			t.Fatal(safeError(e))
		}
		p7m1 := inPath + ".p7m"

		c2, f2, _ := integrationCLI(t)
		f2.signer = chain2.testPKI
		f2.extraCerts = []*x509.Certificate{chain2.Inter}
		f2.tsa = tsa
		if e := executeOperation(c2, "cosign", "--format", "cades", "--timestamp", "required", p7m1); e != nil {
			t.Fatal(safeError(e))
		}
		cosignedPath := filepath.Join(dir, "doc.txt.cosigned.p7m")
		caPath := filepath.Join(dir, "both-roots.pem")
		writePEM(caPath, chain1.Root, chain2.Root)
		verifyOpenSSL(t, cosignedPath, caPath, doc)

		// Countersign one of the two signers and verify again with OpenSSL + Verify.
		rawCosigned, _ := os.ReadFile(cosignedPath)
		vBefore, e := Verify(context.Background(), rawCosigned, VerifyOptions{Policy: "integrity", Offline: true})
		if e != nil || len(vBefore.Signatures) != 2 {
			t.Fatal(e, vBefore)
		}
		c3, f3, _ := integrationCLI(t)
		f3.signer = chain1.testPKI
		if e := executeOperation(c3, "countersign", "--signature", vBefore.Signatures[0].ID, cosignedPath); e != nil {
			t.Fatal(safeError(e))
		}
		counterPath := filepath.Join(dir, "doc.txt.cosigned.countersigned.p7m")
		verifyOpenSSL(t, counterPath, caPath, doc)
		rawCounter, _ := os.ReadFile(counterPath)
		vAfter, e := Verify(context.Background(), rawCounter, VerifyOptions{Policy: "integrity", Offline: true})
		if e != nil || vAfter.Outcome != "valid" || signatureCount(vAfter.Signatures) != 3 {
			t.Fatalf("countersign after cosign failed: %v %+v", e, vAfter)
		}
	})
}

func TestHashOnlyProfileAndCapabilities(t *testing.T) {
	// Profiles with document_transfer=hash_only and legacy document_transfer=full both work.
	for _, transfer := range []string{"hash_only", "full"} {
		t.Run("transfer="+transfer, func(t *testing.T) {
			c, f, dir := integrationCLI(t)
			cfg, e := loadConfig(c.ConfigPath)
			if e != nil {
				t.Fatal(e)
			}
			p := cfg.Profiles["test"]
			p.DocumentTransfer = transfer
			cfg.Profiles["test"] = p
			if e := saveConfig(c.ConfigPath, cfg); e != nil {
				t.Fatal(e)
			}
			inPath := filepath.Join(dir, "file.txt")
			os.WriteFile(inPath, []byte("hash-only transfer test"), 0o600)
			if e := executeOperation(c, "sign", "--format", "cades", inPath); e != nil {
				t.Fatal(safeError(e))
			}
			if f.calls["pkcs7signhash"] != 1 {
				t.Fatalf("expected pkcs7signhash=1, got %v", f.calls)
			}
		})
	}

	// Invalid document_transfer is refused before any network call.
	c, f, dir := integrationCLI(t)
	cfg, _ := loadConfig(c.ConfigPath)
	p := cfg.Profiles["test"]
	p.DocumentTransfer = "invalid"
	cfg.Profiles["test"] = p
	saveConfig(c.ConfigPath, cfg)
	inPath := filepath.Join(dir, "file.txt")
	os.WriteFile(inPath, []byte("x"), 0o600)
	if e := executeOperation(c, "sign", "--format", "cades", inPath); ExitCode(e) != 2 || len(f.calls) != 0 {
		t.Fatalf("expected exit 2 and no calls, got %v %v", e, f.calls)
	}

	// capabilities --json reports hash_only transfer and hash-only-sign implemented.
	var out, errout bytes.Buffer
	if e := Run(context.Background(), []string{"capabilities", "--json"}, &out, &errout); e != nil {
		t.Fatal(e)
	}
	var caps struct {
		DocumentTransfer string   `json:"document_transfer"`
		Implemented      []string `json:"implemented"`
		Unsupported      []string `json:"unsupported"`
	}
	if e := json.Unmarshal(out.Bytes(), &caps); e != nil {
		t.Fatal(e, out.String())
	}
	if caps.DocumentTransfer != "hash_only" || !slices.Contains(caps.Implemented, "hash-only-sign") || slices.Contains(caps.Unsupported, "hash-only-sign") {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
}
