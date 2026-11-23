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
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/big"
	"os"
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
// over an externally computed SHA-256 digest, without signing-time, with the
// signature timestamp when a mark is requested.
func detachedCMS(t *testing.T, digest []byte, p testPKI, mark TokenMaker) []byte {
	t.Helper()
	si := cmsSigner{Version: 1, Issuer: issuerSerial{asn1.RawValue{FullBytes: p.Cert.RawIssuer}, p.Cert.SerialNumber}, Digest: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSASHA256}}
	ct, _ := attr(pkcs7.OIDAttributeContentType, pkcs7.OIDData)
	md, _ := attr(pkcs7.OIDAttributeMessageDigest, digest)
	binding, _ := signingCertAttribute(p.Cert)
	si.Signed = []cmsAttribute{ct, md, binding}
	sort.Slice(si.Signed, func(i, j int) bool {
		a, _ := asn1.Marshal(si.Signed[i])
		b, _ := asn1.Marshal(si.Signed[j])
		return bytes.Compare(a, b) < 0
	})
	h := sha256.Sum256(mustASNSet(si.Signed))
	var e error
	if si.Signature, e = rsa.SignPKCS1v15(rand.Reader, p.Key, crypto.SHA256, h[:]); e != nil {
		t.Fatal(e)
	}
	if mark != nil {
		token, e := mark(context.Background(), si.Signature)
		if e != nil {
			t.Fatal(e)
		}
		si.Unsigned = []cmsAttribute{rawAttr(oidTimestamp, token)}
	}
	sd := cmsSigned{Version: 1, Digests: []pkix.AlgorithmIdentifier{{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}}, Content: cmsContent{Type: pkcs7.OIDData}, Signers: []cmsSigner{si}}
	appendCertificate(&sd, p.Cert)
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

// The CIDSet lists exactly the glyphs with outline data in the embedded
// subset, components of composite glyphs included and empty glyphs such as
// space excluded (ISO 19005-2 6.2.11.4.2, as checked by veraPDF).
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
		// Exactly the glyphs with outline data: veraPDF (PDF/A-2b) also
		// rejects listed glyphs that are empty in the program, like space.
		if present != listed(g) {
			t.Fatalf("glyph %d: in font program %v, in CIDSet %v", g, present, listed(g))
		}
	}
	if composites == 0 {
		t.Fatal("test text should use composite glyphs")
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
