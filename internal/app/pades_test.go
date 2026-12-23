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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/ocsp"
)

// detachedCMS answers pkcs7signhash like ARSS: a detached CAdES SignedData
// over an externally computed SHA-256 digest, without signing-time (PAdES),
// with the signature timestamp when a mark is requested.
func detachedCMS(t *testing.T, digest []byte, p testPKI, mark TokenMaker) []byte {
	return detachedCMSOpts(t, digest, p, mark, false, nil)
}

// detachedCMSOpts builds a detached CAdES SignedData over digest, optionally
// including signing-time (true for CAdES, false for PAdES) and extra chain certs.
func detachedCMSOpts(t *testing.T, digest []byte, p testPKI, mark TokenMaker, includeSigningTime bool, extraCerts []*x509.Certificate) []byte {
	return detachedCMSCustom(t, digest, p, mark, includeSigningTime, extraCerts, nil, "")
}

// detachedCMSCustom builds a detached SignedData over digest, supporting
// extra certificates, CRL/OCSP revocation choices and specific validly-signed
// defect variants for tests.
func detachedCMSCustom(t *testing.T, digest []byte, p testPKI, mark TokenMaker, includeSigningTime bool, extraCerts []*x509.Certificate, extraCRLs [][]byte, defect string) []byte {
	t.Helper()
	digestOID := pkcs7.OIDDigestAlgorithmSHA256
	sigOID := pkcs7.OIDEncryptionAlgorithmRSASHA256
	hashAlg := crypto.SHA256
	if defect == "wrong_digest_alg" {
		digestOID = pkcs7.OIDDigestAlgorithmSHA384
		sigOID = pkcs7.OIDEncryptionAlgorithmRSASHA384
		hashAlg = crypto.SHA384
	}
	si := cmsSigner{Version: 1, Issuer: issuerSerial{asn1.RawValue{FullBytes: p.Cert.RawIssuer}, p.Cert.SerialNumber}, Digest: pkix.AlgorithmIdentifier{Algorithm: digestOID}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: sigOID}}
	if defect == "bad_signer_version" {
		si.Version = 3
	}
	ct, _ := attr(pkcs7.OIDAttributeContentType, pkcs7.OIDData)
	md, _ := attr(pkcs7.OIDAttributeMessageDigest, digest)
	si.Signed = []cmsAttribute{ct, md}
	switch defect {
	case "bad_issuer_serial":
		h := sha256.Sum256(p.Cert.Raw)
		badIS, _ := asn1.Marshal(42)
		binding, _ := attr(oidSigningCertV2, signingCertV2{Certs: []essCert{{Hash: h[:], Issuer: asn1.RawValue{FullBytes: badIS}}}})
		si.Signed = append(si.Signed, binding)
	case "issuer_serial_extra_gn":
		h := sha256.Sum256(p.Cert.Raw)
		dirName, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: p.Cert.RawIssuer})
		extraDNS, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("extra.example")})
		gns, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(dirName, extraDNS...)})
		ser, _ := asn1.Marshal(p.Cert.SerialNumber)
		isSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(gns, ser...)})
		binding, _ := attr(oidSigningCertV2, signingCertV2{Certs: []essCert{{Hash: h[:], Issuer: asn1.RawValue{FullBytes: isSeq}}}})
		si.Signed = append(si.Signed, binding)
	case "issuer_serial_trailing_field":
		h := sha256.Sum256(p.Cert.Raw)
		dirName, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: p.Cert.RawIssuer})
		gns, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: dirName})
		ser, _ := asn1.Marshal(p.Cert.SerialNumber)
		trailing, _ := asn1.Marshal(99)
		body := append(append(gns, ser...), trailing...)
		isSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
		binding, _ := attr(oidSigningCertV2, signingCertV2{Certs: []essCert{{Hash: h[:], Issuer: asn1.RawValue{FullBytes: isSeq}}}})
		si.Signed = append(si.Signed, binding)
	case "issuer_serial_empty_dirname_second_ref":
		h1 := sha256.Sum256(p.Cert.Raw)
		h2 := sha256.Sum256(p.Root.Raw)
		emptyDirName, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: nil})
		gns, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: emptyDirName})
		ser, _ := asn1.Marshal(p.Root.SerialNumber)
		isSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(gns, ser...)})
		binding, _ := attr(oidSigningCertV2, signingCertV2{Certs: []essCert{{Hash: h1[:]}, {Hash: h2[:], Issuer: asn1.RawValue{FullBytes: isSeq}}}})
		si.Signed = append(si.Signed, binding)
	case "issuer_serial_empty_rdn_second_ref":
		h1 := sha256.Sum256(p.Cert.Raw)
		h2 := sha256.Sum256(p.Root.Raw)
		emptyRDN := []byte{0x30, 0x02, 0x31, 0x00}
		dirName, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: emptyRDN})
		gns, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: dirName})
		ser, _ := asn1.Marshal(p.Root.SerialNumber)
		isSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(gns, ser...)})
		binding, _ := attr(oidSigningCertV2, signingCertV2{Certs: []essCert{{Hash: h1[:]}, {Hash: h2[:], Issuer: asn1.RawValue{FullBytes: isSeq}}}})
		si.Signed = append(si.Signed, binding)
	case "issuer_serial_atv_extra_field_second_ref":
		h1 := sha256.Sum256(p.Cert.Raw)
		h2 := sha256.Sum256(p.Root.Raw)
		oidCN, _ := asn1.Marshal(asn1.ObjectIdentifier{2, 5, 4, 3})
		valCN, _ := asn1.Marshal("X")
		atvBody := append(append(oidCN, valCN...), asn1.NullBytes...)
		atv, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: atvBody})
		rdn, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: atv})
		name, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: rdn})
		dirName, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: name})
		gns, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: dirName})
		ser, _ := asn1.Marshal(p.Root.SerialNumber)
		isSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(gns, ser...)})
		binding, _ := attr(oidSigningCertV2, signingCertV2{Certs: []essCert{{Hash: h1[:]}, {Hash: h2[:], Issuer: asn1.RawValue{FullBytes: isSeq}}}})
		si.Signed = append(si.Signed, binding)
	case "no_binding":
		// omit signingCertificateV2
	default:
		binding, _ := signingCertAttribute(p.Cert)
		si.Signed = append(si.Signed, binding)
	}
	switch defect {
	case "bad_signing_time":
		st, _ := attr(pkcs7.OIDAttributeSigningTime, "not-a-time")
		si.Signed = append(si.Signed, st)
	case "generalized_signing_time":
		gt, _ := asn1.MarshalWithParams(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), "generalized")
		si.Signed = append(si.Signed, rawAttr(pkcs7.OIDAttributeSigningTime, gt))
	case "utctime_no_seconds":
		raw, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTCTime, Bytes: []byte("2612231200Z")})
		si.Signed = append(si.Signed, rawAttr(pkcs7.OIDAttributeSigningTime, raw))
	case "utctime_with_offset":
		raw, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTCTime, Bytes: []byte("261223130000+0100")})
		si.Signed = append(si.Signed, rawAttr(pkcs7.OIDAttributeSigningTime, raw))
	case "generalized_fractional":
		raw, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralizedTime, Bytes: []byte("20501223120000.5Z")})
		si.Signed = append(si.Signed, rawAttr(pkcs7.OIDAttributeSigningTime, raw))
	case "multi_signing_time":
		t1, _ := asn1.Marshal(time.Now().UTC().Add(-time.Second))
		t2, _ := asn1.Marshal(time.Now().UTC())
		si.Signed = append(si.Signed, rawAttr(pkcs7.OIDAttributeSigningTime, append(t1, t2...)))
	default:
		if includeSigningTime {
			st, _ := attr(pkcs7.OIDAttributeSigningTime, time.Now().UTC())
			si.Signed = append(si.Signed, st)
		}
	}
	sort.Slice(si.Signed, func(i, j int) bool {
		a, _ := asn1.Marshal(si.Signed[i])
		b, _ := asn1.Marshal(si.Signed[j])
		return bytes.Compare(a, b) < 0
	})
	h := hashAlg.New()
	h.Write(mustASNSet(si.Signed))
	var e error
	if si.Signature, e = rsa.SignPKCS1v15(rand.Reader, p.Key, hashAlg, h.Sum(nil)); e != nil {
		t.Fatal(e)
	}
	if mark != nil {
		token, e := mark(context.Background(), si.Signature)
		if e != nil {
			t.Fatal(e)
		}
		si.Unsigned = []cmsAttribute{rawAttr(oidTimestamp, token)}
	}
	sd := cmsSigned{Version: 1, Digests: []pkix.AlgorithmIdentifier{{Algorithm: digestOID}}, Content: cmsContent{Type: pkcs7.OIDData}, Signers: []cmsSigner{si}}
	appendCertificate(&sd, p.Cert)
	for _, c := range extraCerts {
		appendCertificate(&sd, c)
	}
	if len(extraCRLs) > 0 {
		var joined []byte
		for _, item := range extraCRLs {
			joined = append(joined, item...)
		}
		sd.CRLs = asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: joined}
		if v, e := cmsSignedDataVersion(sd); e == nil {
			sd.Version = v
		}
	}
	out, e := encodeCMS(sd)
	if e != nil {
		t.Fatal(e)
	}
	return out
}

// testPDFWithInfo is testPDF plus a document information dictionary, as
// produced by Chrome headless.
func testPDFWithInfo() []byte {
	base := testPDF()
	prev := regexp.MustCompile(`startxref\s+(\d+)`).FindAllSubmatch(base, -1)
	var b bytes.Buffer
	b.Write(base)
	info := b.Len()
	b.WriteString("6 0 obj\n<< /Title (Certificato di prova) /Producer (Skia/PDF m158) >>\nendobj\n")
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n6 1\n%010d 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Info 6 0 R /Prev %s >>\nstartxref\n%d\n%%%%EOF\n", info, prev[len(prev)-1][1], xref)
	return b.Bytes()
}

// testPDFXrefStream is a two-page PDF whose only cross-reference section is
// a stream, with the page tree kept in an object stream-free layout.
func testPDFXrefStream() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n")
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 595 842] >>",
		"<< /Type /Page /Parent 2 0 R /Annots 5 0 R >>",
		"<< /Type /Page /Parent 2 0 R >>",
		"[]",
	}
	offsets := []int{0}
	for i, s := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, s)
	}
	xrefAt := b.Len()
	offsets = append(offsets, xrefAt)
	var rows bytes.Buffer
	rows.Write([]byte{0, 0, 0, 0, 0, 0xff, 0xff})
	for _, o := range offsets[1:] {
		rows.Write([]byte{1, byte(o >> 24), byte(o >> 16), byte(o >> 8), byte(o), 0, 0})
	}
	fmt.Fprintf(&b, "6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Length %d >>\nstream\n", rows.Len())
	b.Write(rows.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", xrefAt)
	return b.Bytes()
}

func alphaPNG(t *testing.T) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 4, 2))
	img.Set(0, 0, color.NRGBA{200, 10, 10, 255})
	img.Set(1, 0, color.NRGBA{10, 10, 200, 0})
	var b bytes.Buffer
	if e := png.Encode(&b, img); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}

func signedOutput(t *testing.T, dir, name string) (*pdf.Reader, []byte) {
	t.Helper()
	out, e := os.ReadFile(filepath.Join(dir, name))
	if e != nil {
		t.Fatal("output missing", e)
	}
	r, e := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
	if e != nil {
		t.Fatal(e)
	}
	return r, out
}

func widgetOn(t *testing.T, r *pdf.Reader, page int) pdf.Value {
	t.Helper()
	pages, e := pdfPages(r.Trailer().Key("Root"))
	if e != nil || page > len(pages) {
		t.Fatal("pages", e)
	}
	annots := pages[page-1].Key("Annots")
	for i := annots.Len() - 1; i >= 0; i-- {
		if w := annots.Index(i); w.Key("FT").Name() == "Sig" {
			return w
		}
	}
	t.Fatal("no signature widget on page", page)
	return pdf.Value{}
}

func readStream(t *testing.T, v pdf.Value) string {
	t.Helper()
	var b bytes.Buffer
	rc := v.Reader()
	defer rc.Close()
	if _, e := b.ReadFrom(rc); e != nil {
		t.Fatal(e)
	}
	return b.String()
}

func TestLocalVisiblePAdES(t *testing.T) {
	c, f, dir := integrationCLI(t)
	input := testPDFWithInfo()
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, input, 0600)
	logo := filepath.Join(dir, "logo.png")
	os.WriteFile(logo, alphaPNG(t), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", "--timestamp", "required", "--page", "1", "--rect", "50,60,250,120", "--text", "Firmato digitalmente", "--image", logo, path); e != nil {
		t.Fatal(safeError(e))
	}
	if f.calls["pkcs7signhash"] != 1 || f.calls["pdfsignatureV2"] != 0 {
		t.Fatal("PDF must be built locally, Aruba only signs the digest", f.calls)
	}
	r, out := signedOutput(t, dir, "input.signed.pdf")
	if !bytes.HasPrefix(out, input) {
		t.Fatal("original bytes not preserved")
	}
	v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"})
	if e != nil || v.Outcome != "valid" || v.Checks["latest_revision_covered"] != Passed || len(v.Signatures) != 1 || len(v.Signatures[0].Timestamps) != 1 {
		t.Fatalf("verification %v %+v", e, v)
	}
	if r.Trailer().Key("Info").Key("Title").Text() != "Certificato di prova" {
		t.Fatal("document information lost")
	}
	w := widgetOn(t, r, 1)
	rect := w.Key("Rect")
	if rect.Len() != 4 || rect.Index(0).Float64() != 50 || rect.Index(1).Float64() != 60 || rect.Index(2).Float64() != 250 || rect.Index(3).Float64() != 120 {
		t.Fatal("widget rectangle", rect)
	}
	sig := w.Key("V")
	if sig.Key("SubFilter").Name() != "ETSI.CAdES.detached" || sig.Key("Filter").Name() != "Adobe.PPKLite" {
		t.Fatal("signature dictionary", sig)
	}
	if !widgetDrawsItself(w) || inheritedFieldType(w) != "Sig" {
		t.Fatal("widget must carry its own appearance")
	}
	ap := w.Key("AP").Key("N")
	lines := appearanceText(t, ap)
	if !strings.Contains(readStream(t, ap), "/Im1 Do") || len(lines) != 3 || lines[0] != "Firmato digitalmente" || !strings.HasPrefix(lines[2], "GMT") {
		t.Fatalf("appearance text %q", lines)
	}
	im := ap.Key("Resources").Key("XObject").Key("Im1")
	if im.Key("Subtype").Name() != "Image" || im.Key("Width").Int64() != 4 || im.Key("SMask").Key("Subtype").Name() != "Image" {
		t.Fatal("logo transparency must be kept outside PDF/A-1", im)
	}
	font := ap.Key("Resources").Key("Font").Key("F1")
	cid := font.Key("DescendantFonts").Index(0)
	if font.Key("Subtype").Name() != "Type0" || cid.Key("FontDescriptor").Key("FontFile2").Kind() != pdf.Stream || !strings.HasSuffix(font.Key("BaseFont").Name(), "+Lato-Regular") {
		t.Fatal("font must be embedded", font)
	}
}

func TestLocalInvisiblePAdES(t *testing.T) {
	c, f, dir := integrationCLI(t)
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", path); e != nil {
		t.Fatal(safeError(e))
	}
	r, out := signedOutput(t, dir, "input.signed.pdf")
	if f.calls["pkcs7signhash"] != 1 {
		t.Fatal(f.calls)
	}
	// PAdES must send excludeSigningTime=true and omit CMS signingTime (/M is in the PDF).
	sawPAdESReq := false
	for _, raw := range f.requests {
		var env Element
		if xml.Unmarshal(raw, &env) != nil {
			t.Fatal("invalid SOAP XML")
		}
		for _, op := range env.find("pkcs7signhash") {
			sawPAdESReq = true
			if op.value("excludeSigningTime") != "true" {
				t.Fatalf("PAdES must set excludeSigningTime=true, got %q", op.value("excludeSigningTime"))
			}
		}
	}
	if !sawPAdESReq {
		t.Fatal("missing pkcs7signhash request")
	}
	envs, e := pdfEnvelopes(out)
	if e != nil || len(envs) != 1 {
		t.Fatal(e, len(envs))
	}
	sd, e := parseCMS(envs[0].CMS)
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range sd.Signers[0].Signed {
		if a.Type.Equal(pkcs7.OIDAttributeSigningTime) {
			t.Fatal("PAdES CMS must not carry signingTime")
		}
	}
	w := widgetOn(t, r, 1)
	if rect := w.Key("Rect"); rect.Index(2).Float64() != 0 || rect.Index(3).Float64() != 0 {
		t.Fatal("invisible signature must have an empty rectangle")
	}
	if v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"}); e != nil || v.Outcome != "valid" {
		t.Fatal(e, v)
	}
}

func TestLocalPAdESOnXrefStreamAndSecondPage(t *testing.T) {
	c, _, dir := integrationCLI(t)
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDFXrefStream(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", "--page", "2", "--rect", "10,10,110,40", path); e != nil {
		t.Fatal(safeError(e))
	}
	r, out := signedOutput(t, dir, "input.signed.pdf")
	widgetOn(t, r, 2)
	tail := out[len(testPDFXrefStream()):]
	if !bytes.Contains(tail, []byte("/Type /XRef")) {
		t.Fatal("update after a cross-reference stream must use a stream")
	}
	if v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"}); e != nil || v.Outcome != "valid" {
		t.Fatal(e, v)
	}
}

func TestLocalPAdESCosignKeepsFirstSignature(t *testing.T) {
	c, f, dir := integrationCLI(t)
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", "--rect", "10,10,110,40", path); e != nil {
		t.Fatal(safeError(e))
	}
	signed := filepath.Join(dir, "input.signed.pdf")
	if e := executeOperation(c, "cosign", "--format", "pades", "--rect", "200,10,300,40", signed); e != nil {
		t.Fatal(safeError(e))
	}
	_, out := signedOutput(t, dir, "input.signed.cosigned.pdf")
	v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"})
	if e != nil || len(v.Signatures) != 2 || !verifySucceeded(v) {
		t.Fatal(e, v)
	}
	if f.calls["pkcs7signhash"] != 2 {
		t.Fatal(f.calls)
	}
}

func TestLocalPAdESRejectsUnusableCMSWithoutRetry(t *testing.T) {
	for _, mode := range []string{"oversize", "digest"} {
		c, f, dir := integrationCLI(t)
		f.cmsDefect = mode
		path := filepath.Join(dir, "input.pdf")
		os.WriteFile(path, testPDF(), 0600)
		e := executeOperation(c, "sign", "--format", "pades", path)
		want := map[string]string{"oversize": "più grande", "digest": "non copre"}[mode]
		if e == nil || ExitCode(e) != 5 || !strings.Contains(e.Error(), want) {
			t.Fatal(mode, "defective CMS accepted or wrong reason", e)
		}
		if f.calls["pkcs7signhash"] != 1 {
			t.Fatal(mode, "signing must not be retried", f.calls)
		}
		if _, e := os.Stat(filepath.Join(dir, "input.signed.pdf")); e == nil {
			t.Fatal(mode, "output published")
		}
	}
}

// ARSS may answer in BER with indefinite lengths: the PDF gets the DER
// equivalent, and the signature still verifies.
func TestLocalPAdESAcceptsBERFromService(t *testing.T) {
	c, f, dir := integrationCLI(t)
	f.cmsDefect = "ber"
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", path); e != nil {
		t.Fatal(safeError(e))
	}
	_, out := signedOutput(t, dir, "input.signed.pdf")
	if v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"}); e != nil || v.Outcome != "valid" {
		t.Fatal(e, v)
	}
}

// toIndefinite re-encodes the outer SEQUENCE and its [0] wrapper with
// indefinite lengths, as a BER producer would.
func toIndefinite(t *testing.T, der []byte) []byte {
	var outer cmsOuter
	if _, e := asn1.Unmarshal(der, &outer); e != nil {
		t.Fatal(e)
	}
	oid, _ := asn1.Marshal(outer.Type)
	var b bytes.Buffer
	b.Write([]byte{0x30, 0x80})
	b.Write(oid)
	b.Write([]byte{0xa0, 0x80})
	b.Write(outer.Content.Bytes)
	b.Write([]byte{0, 0, 0, 0})
	return b.Bytes()
}

// buildPDF numbers objects from 1, with the catalog first; size 0 writes the
// correct trailer /Size.
func buildPDF(objects []string, size int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	var offsets []int
	for i, s := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, s)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	if size == 0 {
		size = len(objects) + 1
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", size, xref)
	return b.Bytes()
}

const textPage = "<< /Length 44 >>\nstream\nBT /F1 12 Tf 10 10 Td (Hello review) Tj ET\nendstream"
const helvetica = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"

// signLocally runs the full local flow with a synthetic signer and returns
// the published bytes.
func signLocally(t *testing.T, input []byte, args ...string) ([]byte, *fakeAruba, error) {
	t.Helper()
	c, f, dir := integrationCLI(t)
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, input, 0600)
	e := executeOperation(c, "sign", append(append([]string{"--format", "pades"}, args...), path)...)
	out, _ := os.ReadFile(filepath.Join(dir, "input.signed.pdf"))
	return out, f, e
}

func mustSign(t *testing.T, input []byte, args ...string) (*pdf.Reader, []byte) {
	t.Helper()
	out, _, e := signLocally(t, input, args...)
	if e != nil {
		t.Fatal(safeError(e))
	}
	if v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"}); e != nil || v.Outcome != "valid" {
		t.Fatal("verification", e, v)
	}
	r, e := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
	if e != nil {
		t.Fatal(e)
	}
	return r, out
}

// A trailer /Size lower than the objects present must not let new objects
// overwrite them, and references are written back as they were.
func TestLocalPAdESKeepsReferencesAndObjectNumbers(t *testing.T) {
	input := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /Missing 9 0 R >>",
		textPage, helvetica,
	}, 4)
	r, out := mustSign(t, input, "--rect", "10,100,210,150")
	page := r.Page(1).V
	if !strings.Contains(readStream(t, page.Key("Contents")), "Hello review") || page.Key("Resources").Key("Font").Key("F1").Key("BaseFont").Name() != "Helvetica" {
		t.Fatal("page content lost")
	}
	tail := string(out[len(input):])
	if !strings.Contains(tail, "/Missing 9 0 R") {
		t.Fatal("unresolved reference not kept")
	}
	if regexp.MustCompile(`\n[45] 0 obj`).MatchString(tail) {
		t.Fatal("existing objects overwritten")
	}
}

// Pages are found by walking Kids, without trusting /Type or /Count.
func TestLocalPAdESFindsPagesWithoutType(t *testing.T) {
	input := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 2 /MediaBox [0 0 595 842] >>",
		"<< /Parent 2 0 R >>",
		"<< /Type /Page /Parent 2 0 R >>",
		"<< /Type /Page /Parent 2 0 R >>",
	}, 0)
	r, _ := mustSign(t, input, "--page", "2", "--rect", "10,100,210,150")
	w := widgetOn(t, r, 2)
	if id, _ := objID(w.Key("P")); id != 4 {
		t.Fatal("widget not on the second page", id)
	}
	if pages, _ := pdfPages(r.Trailer().Key("Root")); pages[2].Key("Annots").Len() != 0 {
		t.Fatal("widget on the third page")
	}
}

// A shared Annots array is not modified: only the signed page gains the widget.
func TestLocalPAdESSharedAnnotsStayOnOnePage(t *testing.T) {
	input := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 595 842] >>",
		"<< /Type /Page /Parent 2 0 R /Annots 5 0 R >>",
		"<< /Type /Page /Parent 2 0 R /Annots 5 0 R >>",
		"[]",
	}, 0)
	r, _ := mustSign(t, input, "--rect", "10,100,210,150")
	widgetOn(t, r, 1)
	if n := r.Page(2).V.Key("Annots").Len(); n != 0 {
		t.Fatal("widget leaked to the other page", n)
	}
}

// Rewritten dictionaries keep their values exactly and never repeat a key.
func TestLocalPAdESRewritesValuesExactly(t *testing.T) {
	input := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /XYZ 0.004 792.123456 0.005] >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.276 841.8898] /Tiny 0.0004 /Annots null >>",
	}, 0)
	r, out := mustSign(t, input, "--rect", "10,100,210,150")
	page := r.Page(1).V
	box := page.Key("MediaBox")
	if box.Index(2).Float64() != 595.276 || box.Index(3).Float64() != 841.8898 || page.Key("Tiny").Float64() != 0.0004 {
		t.Fatal("page values changed", box, page.Key("Tiny"))
	}
	if r.Trailer().Key("Root").Key("OpenAction").Index(3).Float64() != 792.123456 {
		t.Fatal("catalog values changed")
	}
	pageObj := regexp.MustCompile(`(?s)\n3 0 obj(.*?)endobj`).FindSubmatch(out[len(input):])
	if pageObj == nil || bytes.Count(pageObj[1], []byte("/Annots")) != 1 {
		t.Fatal("page rewritten with a duplicated key")
	}
}

// Problems with the requested appearance surface before any credential.
func TestLocalPAdESAppearanceProblemsBeforeCredentials(t *testing.T) {
	cropped := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /CropBox [0 0 300 300] >>",
	}, 0)
	rotated := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 /Rotate 90 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
	}, 0)
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.jpg")
	var jpg bytes.Buffer
	jpegEncode(t, &jpg)
	os.WriteFile(broken, jpg.Bytes()[:jpg.Len()/2], 0600)
	for _, tc := range []struct {
		name  string
		input []byte
		args  []string
	}{
		{"outside the crop box", cropped, []string{"--rect", "400,400,500,450"}},
		{"too narrow once rotated", rotated, []string{"--rect", "10,10,210,60"}},
		{"too narrow", testPDF(), []string{"--rect", "50,60,53,62"}},
		{"text outside the font", testPDF(), []string{"--rect", "50,60,250,110", "--text", "署名 ✍"}},
		{"truncated image", testPDF(), []string{"--rect", "50,60,250,110", "--image", broken}},
	} {
		for _, dry := range []bool{true, false} {
			args := tc.args
			if dry {
				args = append([]string{"--dry-run"}, args...)
			}
			_, f, e := signLocally(t, tc.input, args...)
			if e == nil || f.calls["listCert"] != 0 {
				t.Fatalf("%s (dry-run %v): accepted or checked too late: %v %v", tc.name, dry, e, f.calls)
			}
		}
	}
}

// A large logo is reduced to what the rectangle can show at 300 dpi.
func TestLocalPAdESDownscalesImages(t *testing.T) {
	dir := t.TempDir()
	logo := filepath.Join(dir, "logo.png")
	img := image.NewNRGBA(image.Rect(0, 0, 2000, 1000))
	for i := range img.Pix {
		img.Pix[i] = byte(i)
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	os.WriteFile(logo, b.Bytes(), 0600)
	r, _ := mustSign(t, testPDF(), "--rect", "50,60,250,110", "--image", logo)
	im := widgetOn(t, r, 1).Key("AP").Key("N").Key("Resources").Key("XObject").Key("Im1")
	// 50 pt square at 300 dpi: about 209 px on the longer side.
	if w, h := im.Key("Width").Int64(), im.Key("Height").Int64(); w > 210 || w < 200 || h < w/2-1 || h > w/2+1 {
		t.Fatal("image not reduced", w, h)
	}
}

func jpegEncode(t *testing.T, b *bytes.Buffer) {
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	if e := jpeg.Encode(b, img, nil); e != nil {
		t.Fatal(e)
	}
}

// appearanceText decodes the text lines of an appearance through the
// ToUnicode map of its font.
func appearanceText(t *testing.T, ap pdf.Value) []string {
	t.Helper()
	cmap := readStream(t, ap.Key("Resources").Key("Font").Key("F1").Key("ToUnicode"))
	toRune := map[string]string{}
	for _, m := range regexp.MustCompile(`<([0-9A-F]{4})> <([0-9A-F]+)>`).FindAllStringSubmatch(cmap, -1) {
		b, _ := hex.DecodeString(m[2])
		var units []uint16
		for i := 0; i+1 < len(b); i += 2 {
			units = append(units, uint16(b[i])<<8|uint16(b[i+1]))
		}
		toRune[m[1]] = string(utf16.Decode(units))
	}
	var lines []string
	for _, m := range regexp.MustCompile(`<([0-9A-F]*)> Tj`).FindAllStringSubmatch(readStream(t, ap), -1) {
		var line strings.Builder
		for i := 0; i+4 <= len(m[1]); i += 4 {
			line.WriteString(toRune[m[1][i:i+4]])
		}
		lines = append(lines, line.String())
	}
	return lines
}

// Names outside Latin-1 are drawn too, with the glyphs embedded.
func TestLocalPAdESDrawsAnyLatoText(t *testing.T) {
	r, _ := mustSign(t, testPDF(), "--rect", "50,60,250,110", "--text", "Ștefan Čapek Ελένη")
	if lines := appearanceText(t, widgetOn(t, r, 1).Key("AP").Key("N")); len(lines) != 3 || lines[0] != "Ștefan Čapek Ελένη" {
		t.Fatalf("%q", lines)
	}
}

// On a rotated page the appearance is drawn upright for the reader: the form
// matrix turns it, and its box has the sides the reader sees.
func TestLocalPAdESRotatedPage(t *testing.T) {
	for rotation, tc := range map[int]struct{ rect, want string }{
		90:  {"100,100,150,300", "[0 1 -1 0 50 0]"},
		180: {"100,100,300,150", "[-1 0 0 -1 200 50]"},
		270: {"100,100,150,300", "[0 -1 1 0 0 200]"},
	} {
		want := tc.want
		input := buildPDF([]string{
			"<< /Type /Catalog /Pages 2 0 R >>",
			fmt.Sprintf("<< /Type /Pages /Kids [3 0 R] /Count 1 /Rotate %d >>", rotation),
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
		}, 0)
		r, _ := mustSign(t, input, "--rect", tc.rect)
		ap := widgetOn(t, r, 1).Key("AP").Key("N")
		var m []string
		for i := 0; i < ap.Key("Matrix").Len(); i++ {
			m = append(m, fmt.Sprint(ap.Key("Matrix").Index(i).Float64()))
		}
		if got := "[" + strings.Join(m, " ") + "]"; got != want {
			t.Fatalf("rotation %d: matrix %s, want %s", rotation, got, want)
		}
		box := ap.Key("BBox")
		if box.Index(2).Float64() != 200 || box.Index(3).Float64() != 50 {
			t.Fatalf("rotation %d: box %v", rotation, box)
		}
	}
}

// ltvPKI is a signer whose certificate names an OCSP responder and the URL of
// its issuer, as qualified certificates do; fetch answers for that CA.
func ltvPKI(t *testing.T) (testPKI, fetchFunc, *int) {
	t.Helper()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LTV TEST ROOT"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, root, root, &rk.PublicKey, rk)
	root, _ = x509.ParseCertificate(der)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "LTV SIGNER"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment, NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		OCSPServer: []string{"http://ocsp.test/"}, IssuingCertificateURL: []string{"http://ca.test/root.cer"}}
	der, _ = x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rk)
	cert, _ := x509.ParseCertificate(der)
	calls := new(int)
	fetch := func(ctx context.Context, address, method string, body []byte, contentType string) ([]byte, error) {
		*calls++
		switch address {
		case "http://ca.test/root.cer":
			return root.Raw, nil
		case "http://ocsp.test/":
			req, e := ocsp.ParseRequest(body)
			if e != nil || req.SerialNumber.Cmp(cert.SerialNumber) != 0 {
				return nil, fmt.Errorf("unexpected OCSP request")
			}
			now := time.Now()
			return ocsp.CreateResponse(root, root, ocsp.Response{Status: ocsp.Good, SerialNumber: cert.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, rk)
		}
		return nil, fmt.Errorf("offline")
	}
	return testPKI{cert, root, key, rk}, fetch, calls
}

// After the signature, validation data (chain and OCSP) are added in a DSS
// revision that changes nothing else; the timestamp chain has no
// revocation source here, which is reported, not fatal.
func TestLocalPAdESAddsValidationData(t *testing.T) {
	c, f, dir := integrationCLI(t)
	signer, fetch, _ := ltvPKI(t)
	f.signer = signer
	c.revocationFetch = fetch
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDFWithInfo(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", "--rect", "50,60,250,110", path); e != nil {
		t.Fatal(safeError(e))
	}
	r, out := signedOutput(t, dir, "input.signed.pdf")
	v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"})
	if e != nil || v.Outcome != "valid" || v.Checks["validation_data_update"] != Passed {
		t.Fatal(e, v)
	}
	dss := r.Trailer().Key("Root").Key("DSS")
	if dss.Key("Certs").Len() < 2 || dss.Key("OCSPs").Len() != 1 {
		t.Fatal("DSS incomplete", dss)
	}
	if r.Trailer().Key("Info").Key("Title").Text() != "Certificato di prova" {
		t.Fatal("document information lost")
	}
	var report Report
	json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report)
	if len(report.Results) != 1 || len(report.Results[0].Warnings) == 0 {
		t.Fatalf("missing note on the timestamp chain: %+v", report.Results)
	}
}

// Without network the signed PDF is still published, without DSS.
func TestLocalPAdESWithoutValidationDataSources(t *testing.T) {
	c, f, dir := integrationCLI(t)
	signer, _, _ := ltvPKI(t)
	f.signer = signer
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", path); e != nil {
		t.Fatal(safeError(e))
	}
	r, out := signedOutput(t, dir, "input.signed.pdf")
	v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity"})
	if e != nil || v.Outcome != "valid" || v.Checks["latest_revision_covered"] != Passed || !r.Trailer().Key("Root").Key("DSS").IsNull() {
		t.Fatal(e, v)
	}
	var report Report
	json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report)
	if len(report.Results[0].Warnings) == 0 {
		t.Fatal("missing warning")
	}
}

// The subset keeps every glyph number of the original font, so every CID
// below numGlyphs exists in the program: veraPDF (PDF/A-1b 6.3.5, PDF/A-2b
// 6.2.11.4.2) requires the CIDSet to list all of them, and no other.
func TestLocalPAdESCIDSetCoversComposites(t *testing.T) {
	r, _ := mustSign(t, testPDF(), "--rect", "50,60,250,110", "--text", "Ștefan Čapek Ελένη")
	desc := widgetOn(t, r, 1).Key("AP").Key("N").Key("Resources").Key("Font").Key("F1").Key("DescendantFonts").Index(0).Key("FontDescriptor")
	program, e := parseTrueType([]byte(readStream(t, desc.Key("FontFile2"))))
	if e != nil {
		t.Fatal(e)
	}
	set := []byte(readStream(t, desc.Key("CIDSet")))
	listed := func(g int) bool { return g/8 < len(set) && set[g/8]&(0x80>>(g%8)) != 0 }
	composites := 0
	for g := 0; g < program.numGlyphs; g++ {
		present := len(program.glyphData(g)) > 0
		if present && len(components(program.glyphData(g))) > 0 {
			composites++
		}
		if !listed(g) {
			t.Fatalf("glyph %d of the program is not in the CIDSet", g)
		}
	}
	if composites == 0 {
		t.Fatal("test text should use composite glyphs")
	}
	for g := program.numGlyphs; g < 8*len(set); g++ {
		if listed(g) {
			t.Fatalf("CIDSet lists glyph %d beyond the program", g)
		}
	}
}

// pdfaDocument declares PDF/A conformance in its XMP metadata.
func pdfaDocument(part string) []byte {
	xmp := `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/" pdfaid:part="` + part + `" pdfaid:conformance="B"/></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`
	return buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
		fmt.Sprintf("<< /Type /Metadata /Subtype /XML /Length %d >>\nstream\n%s\nendstream", len(xmp), xmp),
	}, 0)
}

// PDF/A-1 forbids soft masks: there, and only there, the logo is flattened
// on white.
func TestLocalPAdESFlattensLogoOnlyForPDFA1(t *testing.T) {
	dir := t.TempDir()
	logo := filepath.Join(dir, "logo.png")
	os.WriteFile(logo, alphaPNG(t), 0600)
	for part, flat := range map[string]bool{"1": true, "2": false, "3": false} {
		r, _ := mustSign(t, pdfaDocument(part), "--rect", "50,60,250,110", "--image", logo)
		im := widgetOn(t, r, 1).Key("AP").Key("N").Key("Resources").Key("XObject").Key("Im1")
		if im.Key("SMask").IsNull() != flat {
			t.Fatalf("PDF/A-%s: soft mask present %v", part, !im.Key("SMask").IsNull())
		}
	}
}

func assertCertifyStructure(t *testing.T, r *pdf.Reader, wantDocMDP int) {
	t.Helper()
	root := r.Trailer().Key("Root")
	rootID, rootGen, rootOK := r.Trailer().KeyRef("Root")
	if !rootOK {
		t.Fatal("missing indirect /Root")
	}
	w := widgetOn(t, r, 1)
	sig := w.Key("V")
	sigID, sigGen, sigOK := w.KeyRef("V")
	if !sigOK {
		t.Fatal("missing indirect /V")
	}
	if wantDocMDP == 0 {
		if !root.Key("Perms").IsNull() {
			t.Fatalf("approval signature must not set /Perms: %v", root.Key("Perms"))
		}
		if !sig.Key("Reference").IsNull() {
			t.Fatalf("approval signature must not set /Reference: %v", sig.Key("Reference"))
		}
		return
	}
	permID, permGen, permOK := root.Key("Perms").KeyRef("DocMDP")
	if !permOK || permID != sigID || permGen != sigGen {
		t.Fatalf("/Perms /DocMDP = (%d %d %v), want (%d %d true)", permID, permGen, permOK, sigID, sigGen)
	}
	refs := sig.Key("Reference")
	if refs.Len() != 1 {
		t.Fatalf("/Reference length = %d, want 1", refs.Len())
	}
	sr := refs.Index(0)
	if sr.Key("Type").Name() != "SigRef" || sr.Key("TransformMethod").Name() != "DocMDP" {
		t.Fatalf("bad SigRef: %v", sr)
	}
	tp := sr.Key("TransformParams")
	if tp.Key("Type").Name() != "TransformParams" || tp.Key("P").Int64() != int64(wantDocMDP) || tp.Key("V").Name() != "1.2" {
		t.Fatalf("bad TransformParams: %v", tp)
	}
	dataID, dataGen, dataOK := sr.KeyRef("Data")
	if !dataOK || dataID != rootID || dataGen != rootGen {
		t.Fatalf("/Reference /Data = (%d %d %v), want catalog (%d %d true)", dataID, dataGen, dataOK, rootID, rootGen)
	}
}

// TestLocalPAdESCertifyDocMDP covers default approval and DocMDP P=1, P=2, P=3
// certification signatures, round-trip verification (integrity, trusted, CLI
// verify/inspect) and cross-checks with qpdf and pdfsig when installed.
func TestLocalPAdESCertifyDocMDP(t *testing.T) {
	qpdfPath, _ := exec.LookPath("qpdf")
	pdfsigPath, _ := exec.LookPath("pdfsig")

	for _, tc := range []struct {
		name  string
		level int
		extra []string
	}{
		{"approval default", 0, nil},
		{"certify P=1 invisible", 1, []string{"--certify", "1"}},
		{"certify P=2 visible", 2, []string{"--certify", "2", "--rect", "50,60,250,120"}},
		{"certify P=3 visible", 3, []string{"--certify", "3", "--rect", "50,60,250,120"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, dir := integrationCLI(t)
			pageStream := "BT /F1 12 Tf 10 10 Td (Hello certify) Tj ET"
			input := buildPDF([]string{
				"<< /Type /Catalog /Pages 2 0 R >>",
				"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
				"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
				fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(pageStream), pageStream),
				helvetica,
			}, 0)
			path := filepath.Join(dir, "input.pdf")
			os.WriteFile(path, input, 0600)

			args := append([]string{"--format", "pades"}, tc.extra...)
			args = append(args, path)
			if e := executeOperation(c, "sign", args...); e != nil {
				t.Fatal(safeError(e))
			}

			var report Report
			if e := json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report); e != nil {
				t.Fatal(e)
			}
			if report.DocMDP != tc.level {
				t.Fatalf("report.DocMDP = %d, want %d", report.DocMDP, tc.level)
			}
			if len(report.Results) != 1 || report.Results[0].Outcome != "completed" || report.Results[0].Verification == nil {
				t.Fatalf("unexpected report: %+v", report.Results)
			}
			if got := report.Results[0].Verification.Signatures[0].DocMDP; got != tc.level {
				t.Fatalf("report signature DocMDP = %d, want %d", got, tc.level)
			}

			r, out := signedOutput(t, dir, "input.signed.pdf")
			if !bytes.HasPrefix(out, input) {
				t.Fatal("original bytes not preserved")
			}
			assertCertifyStructure(t, r, tc.level)

			// Round-trip verify with integrity policy.
			v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity", Offline: true})
			if e != nil || v.Outcome != "valid" || len(v.Signatures) != 1 || v.Signatures[0].DocMDP != tc.level {
				t.Fatalf("integrity verify: err=%v v=%+v", e, v)
			}

			// Round-trip verify with CLI verify and inspect (JSON + text).
			signedPath := filepath.Join(dir, "input.signed.pdf")
			rootsPath := filepath.Join(dir, "roots.pem")
			var rootsPEM bytes.Buffer
			pem.Encode(&rootsPEM, &pem.Block{Type: "CERTIFICATE", Bytes: f.signer.Root.Raw})
			os.WriteFile(rootsPath, rootsPEM.Bytes(), 0600)

			res := runCLI(t, nil, nil, "verify", "--json", "--policy", "integrity", "--offline", signedPath)
			if res.code != 0 || res.stderr != "" {
				t.Fatalf("cli verify integrity: %+v", res)
			}
			var vr Report
			if e := json.Unmarshal([]byte(res.stdout), &vr); e != nil {
				t.Fatal(e)
			}
			if len(vr.Results) != 1 || vr.Results[0].Verification == nil || vr.Results[0].Verification.Signatures[0].DocMDP != tc.level {
				t.Fatalf("cli verify doc_mdp: %+v", vr)
			}

			resText := runCLI(t, nil, nil, "inspect", signedPath)
			if resText.code != 0 {
				t.Fatalf("cli inspect text: %+v", resText)
			}
			if tc.level > 0 {
				want := fmt.Sprintf("certificazione P=%d", tc.level)
				if !strings.Contains(resText.stdout, want) {
					t.Fatalf("inspect text missing %q:\n%s", want, resText.stdout)
				}
			} else if strings.Contains(resText.stdout, "certificazione") {
				t.Fatalf("approval inspect text must not claim certification:\n%s", resText.stdout)
			}

			// Round-trip verify --policy trusted (offline without OCSP evidence: trust passes, revocation unknown -> exit 6).
			resTrusted := runCLI(t, nil, nil, "verify", "--json", "--policy", "trusted", "--offline", "--trust-roots", rootsPath, signedPath)
			if resTrusted.code != 6 {
				t.Fatalf("cli verify trusted: got exit %d, want 6: %+v", resTrusted.code, resTrusted)
			}
			var vt Report
			if e := json.Unmarshal([]byte(resTrusted.stdout), &vt); e != nil {
				t.Fatal(e)
			}
			if vt.Results[0].Verification.Signatures[0].Checks["trust"] != Passed {
				t.Fatalf("trusted check failed: %+v", vt.Results[0].Verification.Signatures[0].Checks)
			}

			if qpdfPath != "" {
				cmd := exec.Command(qpdfPath, "--check", signedPath)
				if qout, qe := cmd.CombinedOutput(); qe != nil {
					t.Fatalf("qpdf --check failed: %v\n%s", qe, qout)
				}
			}
			if pdfsigPath != "" {
				cmd := exec.Command(pdfsigPath, "-nocert", signedPath)
				pout, pe := cmd.CombinedOutput()
				if pe != nil {
					t.Fatalf("pdfsig failed: %v\n%s", pe, pout)
				}
				ps := string(pout)
				if !strings.Contains(ps, "Signature is Valid.") {
					t.Fatalf("pdfsig did not validate signature:\n%s", ps)
				}
				if !strings.Contains(ps, "Total document signed") {
					t.Fatalf("pdfsig did not report full document signed:\n%s", ps)
				}
			}
		})
	}
}

// Certification must write /Perms into the catalog even when AcroForm is an
// indirect object, and work with inline AcroForm, xref streams and PDF/A.
func TestLocalPAdESCertifyIndirectAcroFormXrefStreamAndPDFA(t *testing.T) {
	indirectAcroForm := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Annots [5 0 R] >>",
		"<< /Fields [5 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [0 0 0 0] /P 3 0 R >>",
	}, 0)
	inlineAcroForm := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
	}, 0)
	for _, tc := range []struct {
		name  string
		input []byte
		level int
	}{
		{"indirect AcroForm with empty sig field", indirectAcroForm, 2},
		{"inline AcroForm", inlineAcroForm, 1},
		{"xref stream", testPDFXrefStream(), 3},
		{"PDF/A-1b", pdfaDocument("1"), 1},
		{"PDF/A-2b", pdfaDocument("2"), 2},
		{"PDF/A-3b", pdfaDocument("3"), 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, out := mustSign(t, tc.input, "--certify", fmt.Sprint(tc.level), "--rect", "50,60,250,110")
			assertCertifyStructure(t, r, tc.level)
			v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity", Offline: true})
			if e != nil || v.Outcome != "valid" || len(v.Signatures) != 1 || v.Signatures[0].DocMDP != tc.level {
				t.Fatalf("verify: err=%v v=%+v", e, v)
			}
			if tc.name == "indirect AcroForm with empty sig field" {
				// Both the existing empty field and the new certification field stay in AcroForm.
				if _, _, ok := r.Trailer().Key("Root").KeyRef("AcroForm"); !ok {
					t.Fatal("indirect /AcroForm reference was lost")
				}
				if n := r.Trailer().Key("Root").Key("AcroForm").Key("Fields").Len(); n != 2 {
					t.Fatalf("expected 2 fields, got %d", n)
				}
			}
		})
	}
}

// Adding PAdES-LT validation data (DSS) after a certification signature keeps
// /Perms /DocMDP intact and verifies cleanly for P=1, P=2 and P=3.
func TestLocalPAdESCertifyWithDSS(t *testing.T) {
	for _, level := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("P=%d", level), func(t *testing.T) {
			c, f, dir := integrationCLI(t)
			signer, fetch, _ := ltvPKI(t)
			f.signer = signer
			c.revocationFetch = fetch
			path := filepath.Join(dir, "input.pdf")
			os.WriteFile(path, testPDFWithInfo(), 0600)
			if e := executeOperation(c, "sign", "--format", "pades", "--certify", fmt.Sprint(level), "--rect", "50,60,250,110", path); e != nil {
				t.Fatal(safeError(e))
			}
			r, out := signedOutput(t, dir, "input.signed.pdf")
			assertCertifyStructure(t, r, level)
			if r.Trailer().Key("Root").Key("DSS").Key("OCSPs").Len() != 1 {
				t.Fatal("DSS not added")
			}
			v, e := Verify(context.Background(), out, VerifyOptions{Policy: "integrity", Offline: true})
			if e != nil || v.Outcome != "valid" || v.Checks["validation_data_update"] != Passed || v.Signatures[0].DocMDP != level {
				t.Fatalf("verify with DSS: err=%v v=%+v", e, v)
			}
		})
	}
}

// Round-trip certification policy check: a second signature after P=1 makes
// verification fail; after P=2 or P=3 it stays valid.
func TestLocalPAdESCertifyLaterSignaturePolicy(t *testing.T) {
	second := pki(t, false)
	signSecond := func(d []byte) []byte { return detachedCMS(t, d, second, nil) }
	for _, tc := range []struct {
		level   int
		outcome string
	}{
		{1, "invalid"},
		{2, "valid"},
		{3, "valid"},
	} {
		t.Run(fmt.Sprintf("P=%d", tc.level), func(t *testing.T) {
			_, certified := mustSign(t, testPDF(), "--certify", fmt.Sprint(tc.level))
			withSecond := padesRaw(t, certified, signSecond)
			v, e := Verify(context.Background(), withSecond, VerifyOptions{Policy: "integrity", Offline: true})
			if e != nil {
				t.Fatal(e)
			}
			if v.Outcome != tc.outcome {
				t.Fatalf("P=%d with second signature: outcome=%s want=%s checks=%v sigs=%+v", tc.level, v.Outcome, tc.outcome, v.Checks, v.Signatures)
			}
			if v.Signatures[0].DocMDP != tc.level || v.Signatures[1].DocMDP != 0 {
				t.Fatalf("unexpected DocMDP values: %d, %d", v.Signatures[0].DocMDP, v.Signatures[1].DocMDP)
			}
		})
	}
}

func TestLocalPAdESCertifyDryRunAndManifest(t *testing.T) {
	c, f, dir := integrationCLI(t)
	path := filepath.Join(dir, "doc.pdf")
	os.WriteFile(path, testPDF(), 0600)

	// Dry-run JSON includes doc_mdp without contacting remote services.
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--certify", "2", path); e != nil {
		t.Fatal(safeError(e))
	}
	var dryReport Report
	if e := json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &dryReport); e != nil {
		t.Fatal(e)
	}
	if dryReport.DocMDP != 2 || len(dryReport.Results) != 1 || dryReport.Results[0].Outcome != "planned" {
		t.Fatalf("dry-run report: %+v", dryReport)
	}
	if len(f.calls) != 0 {
		t.Fatal("service contacted during dry-run", f.calls)
	}

	// Dry-run text shows the certification level.
	c.JSON = false
	c.Out = &bytes.Buffer{}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--certify", "2", path); e != nil {
		t.Fatal(safeError(e))
	}
	if text := c.Out.(*bytes.Buffer).String(); !strings.Contains(text, "DocMDP P=2 (moduli e firme)") {
		t.Fatalf("dry-run text missing certification info:\n%s", text)
	}

	// Approval dry-run omits doc_mdp from JSON and text.
	c.JSON = true
	c.Out = &bytes.Buffer{}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", path); e != nil {
		t.Fatal(safeError(e))
	}
	if strings.Contains(c.Out.(*bytes.Buffer).String(), "doc_mdp") {
		t.Fatalf("approval dry-run must omit doc_mdp: %s", c.Out.(*bytes.Buffer).String())
	}

	// Real sign writes manifest with doc_mdp.
	manifest := filepath.Join(dir, "manifest.json")
	c.Out = &bytes.Buffer{}
	if e := executeOperation(c, "sign", "--format", "pades", "--certify", "3", "--manifest", manifest, path); e != nil {
		t.Fatal(safeError(e))
	}
	mb, e := os.ReadFile(manifest)
	if e != nil {
		t.Fatal(e)
	}
	var mReport Report
	if e := json.Unmarshal(mb, &mReport); e != nil {
		t.Fatal(e)
	}
	if mReport.DocMDP != 3 || mReport.Results[0].Verification == nil || mReport.Results[0].Verification.Signatures[0].DocMDP != 3 {
		t.Fatalf("manifest missing doc_mdp: %+v", mReport)
	}
}

func TestLocalPAdESCertifyValidationErrors(t *testing.T) {
	c, f, dir := integrationCLI(t)
	pdfPath := filepath.Join(dir, "doc.pdf")
	os.WriteFile(pdfPath, testPDF(), 0600)

	// Disallowed with CAdES (explicit or default).
	for _, args := range [][]string{
		{"--format", "cades", "--certify", "1", pdfPath},
		{"--certify", "2", pdfPath},
		{"--dry-run", "--format", "cades", "--certify", "3", pdfPath},
	} {
		e := executeOperation(c, "sign", args...)
		if ExitCode(e) != 2 || errorKind(e) != "certify" {
			t.Fatalf("%v: got exit=%d kind=%s err=%v", args, ExitCode(e), errorKind(e), e)
		}
	}

	// Invalid --certify values (including empty string) are refused without echoing.
	for _, bad := range []string{"0", "4", "-1", "p1", "xyz", ""} {
		e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--certify", bad, pdfPath)
		if ExitCode(e) != 2 || errorKind(e) != "certify" {
			t.Fatalf("--certify %q: got exit=%d kind=%s err=%v", bad, ExitCode(e), errorKind(e), e)
		}
		if bad != "" && strings.Contains(e.Error(), bad) {
			t.Fatalf("--certify %q echoed invalid value: %v", bad, e)
		}
	}

	// Disallowed on cosign, countersign, timestamp with consistent certify error kind.
	for _, op := range []string{"cosign", "countersign", "timestamp"} {
		e := c.run(context.Background(), []string{op, "--format", "pades", "--certify", "1", pdfPath})
		if ExitCode(e) != 2 || errorKind(e) != "certify" || !strings.Contains(e.Error(), "--certify") {
			t.Fatalf("%s --certify: got exit=%d kind=%s err=%v", op, ExitCode(e), errorKind(e), e)
		}
	}

	// Already signed PDF (approval) cannot be certified; error names the file.
	_, approvalSigned := mustSign(t, testPDF())
	signedPath := filepath.Join(dir, "already-signed.pdf")
	os.WriteFile(signedPath, approvalSigned, 0600)
	for _, dry := range []bool{true, false} {
		args := []string{"--format", "pades", "--certify", "1", signedPath}
		if dry {
			args = append([]string{"--dry-run"}, args...)
		}
		e := executeOperation(c, "sign", args...)
		if ExitCode(e) != 2 || errorKind(e) != "already_signed" || !strings.Contains(e.Error(), "certificazione") || !strings.Contains(e.Error(), "already-signed.pdf") {
			t.Fatalf("already signed (dry=%v): exit=%d kind=%s err=%v", dry, ExitCode(e), errorKind(e), e)
		}
	}

	// Already DocTimeStamped PDF cannot be certified.
	tsa := pki(t, true)
	stamped, e := pdfTimestamp(context.Background(), testPDF(), mockTSA(t, tsa))
	if e != nil {
		t.Fatal(e)
	}
	stampedPath := filepath.Join(dir, "stamped.pdf")
	os.WriteFile(stampedPath, stamped, 0600)
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--certify", "2", stampedPath); ExitCode(e) != 2 || errorKind(e) != "already_signed" {
		t.Fatalf("already timestamped: exit=%d kind=%s err=%v", ExitCode(e), errorKind(e), e)
	}

	// Already certified PDF is refused before credentials.
	_, certified := mustSign(t, testPDF(), "--certify", "2")
	certPath := filepath.Join(dir, "already-certified.pdf")
	os.WriteFile(certPath, certified, 0600)
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--certify", "2", certPath); ExitCode(e) != 8 || errorKind(e) != "pdf_permissions" {
		t.Fatalf("already certified: exit=%d kind=%s err=%v", ExitCode(e), errorKind(e), e)
	}

	// Orphan signature dictionary (removed from AcroForm /Fields) is still refused.
	orphan := appendRevision(t, approvalSigned, func(cat string) string {
		return regexp.MustCompile(`/AcroForm <<[^>]*>>`).ReplaceAllString(cat, `/AcroForm << /Fields [] >>`)
	}, nil)
	orphanPath := filepath.Join(dir, "orphan-sig.pdf")
	os.WriteFile(orphanPath, orphan, 0600)
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--certify", "1", orphanPath); ExitCode(e) != 2 || errorKind(e) != "already_signed" || !strings.Contains(e.Error(), "orphan-sig.pdf") {
		t.Fatalf("orphan signature: exit=%d kind=%s err=%v", ExitCode(e), errorKind(e), e)
	}

	// Signature hidden deeper than 32 levels in AcroForm /Fields must fail preflight instead of being skipped.
	deepObjs := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
	}
	for i := 0; i < 34; i++ {
		nextID := 5 + i
		if i < 33 {
			deepObjs = append(deepObjs, fmt.Sprintf("<< /T (G%d) /Kids [%d 0 R] >>", i, nextID))
		} else {
			deepObjs = append(deepObjs, "<< /FT /Sig /T (DeepSig) >>")
		}
	}
	deepPath := filepath.Join(dir, "deep-fields.pdf")
	os.WriteFile(deepPath, buildPDF(deepObjs, 0), 0600)
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--certify", "1", deepPath); e == nil {
		t.Fatal("deep AcroForm field tree accepted for certification")
	}

	// Direct preparePAdES guards against invalid docMDP, orphan signatures, and already-signed PDFs.
	if _, e := preparePAdES(approvalSigned, nil, "Signer", time.Now(), 2); ExitCode(e) != 2 || errorKind(e) != "already_signed" {
		t.Fatalf("preparePAdES already signed: exit=%d kind=%s err=%v", ExitCode(e), errorKind(e), e)
	}
	if _, e := preparePAdES(orphan, nil, "Signer", time.Now(), 2); ExitCode(e) != 2 || errorKind(e) != "already_signed" {
		t.Fatalf("preparePAdES orphan signature: exit=%d kind=%s err=%v", ExitCode(e), errorKind(e), e)
	}
	if _, e := preparePAdES(testPDF(), nil, "Signer", time.Now(), 4); ExitCode(e) != 2 || errorKind(e) != "certify" {
		t.Fatalf("preparePAdES invalid docMDP: exit=%d kind=%s err=%v", ExitCode(e), errorKind(e), e)
	}

	if len(f.calls) != 0 {
		t.Fatal("service must never be contacted on validation errors", f.calls)
	}
}

// Review regressions for DocMDP verification: out-of-range /P values,
// non-first DocMDP signatures, duplicate DocMDP signatures, and mismatched
// /Catalog /Perms /DocMDP links must fail verification and never emit invalid
// doc_mdp values in JSON.
func TestVerifyRejectsInvalidDocMDP(t *testing.T) {
	first, second := pki(t, false), pki(t, false)
	sign := func(p testPKI) func([]byte) []byte {
		return func(d []byte) []byte { return detachedCMS(t, d, p, nil) }
	}

	// Out-of-range /P values (4, -1, 0) fail doc_mdp and stay omitted from JSON.
	for _, badP := range []int{4, -1, 0} {
		doc := padesEdited(t, testPDF(), certify(t, badP), sign(first))
		v, e := Verify(context.Background(), doc, VerifyOptions{Policy: "integrity", Offline: true})
		if e != nil {
			t.Fatalf("/P %d: unexpected error %v", badP, e)
		}
		if v.Outcome != "invalid" || v.Signatures[0].Checks["doc_mdp"] != Failed || v.Signatures[0].DocMDP != 0 {
			t.Fatalf("/P %d: outcome=%s checks=%v doc_mdp=%d", badP, v.Outcome, v.Signatures[0].Checks, v.Signatures[0].DocMDP)
		}
	}

	// Approval signature followed by a second signature claiming DocMDP P=2 must be invalid.
	approval := padesRaw(t, testPDF(), sign(first))
	secondDocMDP := padesEdited(t, approval, certify(t, 2), sign(second))
	v, e := Verify(context.Background(), secondDocMDP, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil {
		t.Fatal(e)
	}
	if v.Outcome != "invalid" || v.Signatures[1].Checks["doc_mdp"] != Failed || v.Signatures[1].DocMDP != 0 {
		t.Fatalf("second signature DocMDP accepted: outcome=%s sigs=%+v", v.Outcome, v.Signatures)
	}

	// Two DocMDP signatures in the same document must both fail doc_mdp.
	_, firstCert := mustSign(t, testPDF(), "--certify", "2")
	bothDocMDP := padesEdited(t, firstCert, certify(t, 2), sign(second))
	v, e = Verify(context.Background(), bothDocMDP, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil {
		t.Fatal(e)
	}
	if v.Outcome != "invalid" || v.Signatures[0].Checks["doc_mdp"] != Failed || v.Signatures[1].Checks["doc_mdp"] != Failed || v.Signatures[0].DocMDP != 0 || v.Signatures[1].DocMDP != 0 {
		t.Fatalf("duplicate DocMDP accepted: outcome=%s sigs=%+v", v.Outcome, v.Signatures)
	}

	// A signature with /Reference /DocMDP but no /Catalog /Perms /DocMDP is not reported as catalog certification.
	noPerms := padesEdited(t, testPDF(), certify(t, 2), sign(first))
	v, e = Verify(context.Background(), noPerms, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil || v.Outcome != "valid" || v.Signatures[0].DocMDP != 0 {
		t.Fatalf("no /Perms DocMDP: err=%v outcome=%s doc_mdp=%d", e, v.Outcome, v.Signatures[0].DocMDP)
	}

	// Malformed /TransformParams (string) and /Data pointing to a page (3 0 R) must fail doc_mdp.
	replaceSigRef := func(ref string) func([]byte) {
		return func(b []byte) {
			name := []byte("/Name (" + strings.Repeat("X", 160) + ")")
			i := bytes.LastIndex(b, name)
			if i < 0 {
				t.Fatal("signature name not found")
			}
			copy(b[i:], append([]byte(ref), bytes.Repeat([]byte(" "), len(name)-len(ref))...))
		}
	}
	for _, tc := range []struct {
		name, ref string
	}{
		{"string TransformParams", "/Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams (bad) /Data 1 0 R >>]"},
		{"Data points to page", "/Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P 2 /V /1.2 >> /Data 3 0 R >>]"},
	} {
		doc := padesEdited(t, testPDF(), replaceSigRef(tc.ref), sign(first))
		v, e := Verify(context.Background(), doc, VerifyOptions{Policy: "integrity", Offline: true})
		if e != nil {
			t.Fatalf("%s: unexpected error %v", tc.name, e)
		}
		if v.Outcome != "invalid" || v.Signatures[0].Checks["doc_mdp"] != Failed || v.Signatures[0].DocMDP != 0 {
			t.Fatalf("%s: outcome=%s checks=%v doc_mdp=%d", tc.name, v.Outcome, v.Signatures[0].Checks, v.Signatures[0].DocMDP)
		}
	}

	// Unresolvable /Catalog /Perms /DocMDP reference must fail verification.
	danglingBase := buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R /Perms << /DocMDP 999 0 R >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
	}, 0)
	danglingSigned := padesRaw(t, danglingBase, sign(first))
	v, e = Verify(context.Background(), danglingSigned, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil {
		t.Fatal(e)
	}
	if v.Outcome != "invalid" || v.Checks["doc_mdp"] != Failed || v.Signatures[0].DocMDP != 0 {
		t.Fatalf("dangling /Perms /DocMDP accepted: outcome=%s checks=%v sigs=%+v", v.Outcome, v.Checks, v.Signatures)
	}
}

// A PDF right at maxSignatureFieldNodes (100 groups * 999 kids = 100,000 nodes)
// must be refused in preflight before any remote signing call, since adding the
// new signature field would push it over the verify limit.
func TestLocalPAdESRefusesFieldLimitBoundaryBeforeSigning(t *testing.T) {
	// 100 groups, each with 999 references to a shared leaf field -> 100 + 99,900 = 100,000 nodes.
	var topRefs []string
	var objs []string
	objs = append(objs,
		"", // placeholder for catalog (1)
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
		"<< /FT /Tx /T (Leaf) >>", // obj 4: shared leaf
	)
	kids := strings.TrimSpace(strings.Repeat("4 0 R ", 999))
	for i := 0; i < 100; i++ {
		id := len(objs) + 1
		topRefs = append(topRefs, fmt.Sprintf("%d 0 R", id))
		objs = append(objs, fmt.Sprintf("<< /T (G%d) /Kids [%s] >>", i, kids))
	}
	objs[0] = fmt.Sprintf("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [%s] >> >>", strings.Join(topRefs, " "))
	input := buildPDF(objs, 0)

	c, f, dir := integrationCLI(t)
	path := filepath.Join(dir, "at-limit.pdf")
	os.WriteFile(path, input, 0600)
	for _, args := range [][]string{
		{"--dry-run", "--format", "pades", path},
		{"--dry-run", "--format", "pades", "--certify", "2", path},
		{"--format", "pades", "--certify", "2", path},
	} {
		e := executeOperation(c, "sign", args...)
		if ExitCode(e) != 2 {
			t.Fatalf("%v: got exit=%d err=%v, want 2", args, ExitCode(e), e)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("remote service must not be called at field limit: %v", f.calls)
	}
}
