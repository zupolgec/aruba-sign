package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	cryptorc4 "crypto/rc4"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// Signed PDFs from other producers, rebuilt with synthetic keys: each case
// reproduces a byte layout seen in real documents that aruba-sign rejected
// although OpenSSL or pyHanko verify them.

// padesRaw signs input with an invisible field and writes the bytes returned
// by makeCMS into /Contents exactly, without normalising them to DER.
func padesRaw(t *testing.T, input []byte, makeCMS func(digest []byte) []byte) []byte {
	t.Helper()
	p, e := preparePAdES(input, nil, "TEST SIGNER", time.Now(), 0)
	if e != nil {
		t.Fatal(e)
	}
	raw := makeCMS(p.digest)
	if 2*len(raw) > p.contentsEnd-p.contentsStart-2 {
		t.Fatal("CMS larger than the placeholder")
	}
	out := bytes.Clone(p.data)
	hex.Encode(out[p.contentsStart+1:], raw)
	return out
}

func verifyIntegrity(t *testing.T, data []byte) Verification {
	t.Helper()
	r, e := Verify(context.Background(), data, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil {
		t.Fatalf("verify: %v", e)
	}
	return r
}

func wantOutcome(t *testing.T, r Verification, outcome string) {
	t.Helper()
	if r.Outcome != outcome {
		t.Fatalf("outcome %s, want %s; checks %v; signatures %+v; warnings %q", r.Outcome, outcome, r.Checks, r.Signatures, r.Warnings)
	}
}

func signatureWarnings(r Verification) string {
	var all []string
	for _, s := range r.Signatures {
		all = append(all, s.Warnings...)
	}
	return strings.Join(append(all, r.Warnings...), " | ")
}

// Many Java signers write the CMS with indefinite lengths (BER).
func TestPDFSignatureInBERIsVerified(t *testing.T) {
	p := pki(t, false)
	signed := padesRaw(t, testPDF(), func(d []byte) []byte { return toIndefinite(t, detachedCMS(t, d, p, nil)) })
	r := verifyIntegrity(t, signed)
	wantOutcome(t, r, "valid")
	if r.Checks["latest_revision_covered"] != Passed {
		t.Fatal(r.Checks)
	}
	tampered := bytes.Replace(signed, []byte("Technical signing"), []byte("Technical singing"), 1)
	wantOutcome(t, verifyIntegrity(t, tampered), "invalid")
}

// InfoCert GoSign leaves one 0xFF byte right after the CMS, then zeros.
func TestPDFSignatureFollowedByOneFFByte(t *testing.T) {
	p := pki(t, false)
	for _, tc := range []struct {
		name  string
		tail  []byte
		valid bool
	}{
		{"one FF", []byte{0xff}, true},
		{"two FF", []byte{0xff, 0xff}, false},
		{"zero then FF", []byte{0x00, 0xff}, false},
		{"other byte", []byte{0x01}, false},
	} {
		signed := padesRaw(t, testPDF(), func(d []byte) []byte { return append(detachedCMS(t, d, p, nil), tc.tail...) })
		r, e := Verify(context.Background(), signed, VerifyOptions{Policy: "integrity", Offline: true})
		if tc.valid && (e != nil || r.Outcome != "valid") {
			t.Fatalf("%s: %v %v", tc.name, e, r)
		}
		if !tc.valid && e == nil && r.Outcome == "valid" {
			t.Fatalf("%s: accepted", tc.name)
		}
	}
}

// signedAttrsCMS builds a detached CMS over digest whose signature is made by
// sign over the DER signed attributes, with the given signature algorithm.
func signedAttrsCMS(t *testing.T, digest []byte, cert *x509.Certificate, alg pkix.AlgorithmIdentifier, sign func(signed []byte) []byte) []byte {
	t.Helper()
	si := cmsSigner{Version: 1, Issuer: issuerSerial{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber}, Digest: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}, Algorithm: alg}
	ct, _ := attr(pkcs7.OIDAttributeContentType, pkcs7.OIDData)
	md, _ := attr(pkcs7.OIDAttributeMessageDigest, digest)
	binding, _ := signingCertAttribute(cert)
	si.Signed = []cmsAttribute{ct, md, binding}
	sortAttributes(si.Signed)
	si.Signature = sign(mustASNSet(si.Signed))
	sd := cmsSigned{Version: 1, Digests: []pkix.AlgorithmIdentifier{{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}}, Content: cmsContent{Type: pkcs7.OIDData}, Signers: []cmsSigner{si}}
	appendCertificate(&sd, cert)
	out, e := encodeCMS(sd)
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func sortAttributes(attrs []cmsAttribute) {
	for i := 1; i < len(attrs); i++ {
		for j := i; j > 0; j-- {
			a, _ := asn1.Marshal(attrs[j-1])
			b, _ := asn1.Marshal(attrs[j])
			if bytes.Compare(a, b) <= 0 {
				break
			}
			attrs[j-1], attrs[j] = attrs[j], attrs[j-1]
		}
	}
}

var sha256NoNullPrefix = []byte{0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20}

// rsaNoNull signs like some Italian HSM services: PKCS#1 v1.5 whose
// DigestInfo omits the NULL parameters of the SHA-256 identifier.
func rsaNoNull(key *rsa.PrivateKey, signed []byte, flip bool) []byte {
	h := sha256.Sum256(signed)
	if flip {
		h[0] ^= 1
	}
	k := key.Size()
	em := make([]byte, k)
	em[1] = 1
	t := append(append([]byte(nil), sha256NoNullPrefix...), h[:]...)
	for i := 2; i < k-len(t)-1; i++ {
		em[i] = 0xff
	}
	copy(em[k-len(t):], t)
	s := new(big.Int).Exp(new(big.Int).SetBytes(em), key.D, key.N)
	return s.FillBytes(make([]byte, k))
}

func TestPDFSignatureWithoutDigestInfoNullIsValidWithWarning(t *testing.T) {
	p := pki(t, false)
	rsaAlg := pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSA, Parameters: asn1.NullRawValue}
	signed := padesRaw(t, testPDF(), func(d []byte) []byte {
		return signedAttrsCMS(t, d, p.Cert, rsaAlg, func(b []byte) []byte { return rsaNoNull(p.Key, b, false) })
	})
	r := verifyIntegrity(t, signed)
	wantOutcome(t, r, "valid")
	if !strings.Contains(signatureWarnings(r), "NULL") {
		t.Fatalf("no warning: %q", signatureWarnings(r))
	}
	forged := padesRaw(t, testPDF(), func(d []byte) []byte {
		return signedAttrsCMS(t, d, p.Cert, rsaAlg, func(b []byte) []byte { return rsaNoNull(p.Key, b, true) })
	})
	wantOutcome(t, verifyIntegrity(t, forged), "invalid")
	tampered := bytes.Replace(signed, []byte("Technical signing"), []byte("Technical singing"), 1)
	wantOutcome(t, verifyIntegrity(t, tampered), "invalid")
}

func pssAlgorithm(t *testing.T) pkix.AlgorithmIdentifier {
	t.Helper()
	sha := pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256, Parameters: asn1.NullRawValue}
	shaDER, _ := asn1.Marshal(sha)
	params := struct {
		Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		MGF  pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		Salt int                      `asn1:"explicit,tag:2"`
	}{sha, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}, Parameters: asn1.RawValue{FullBytes: shaDER}}, 32}
	der, e := asn1.Marshal(params)
	if e != nil {
		t.Fatal(e)
	}
	return pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, Parameters: asn1.RawValue{FullBytes: der}}
}

func signPSS(t *testing.T, key *rsa.PrivateKey) func([]byte) []byte {
	return func(b []byte) []byte {
		h := sha256.Sum256(b)
		s, e := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: 32})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
}

func TestPDFSignatureWithRSAPSS(t *testing.T) {
	p := pki(t, false)
	signed := padesRaw(t, testPDF(), func(d []byte) []byte { return signedAttrsCMS(t, d, p.Cert, pssAlgorithm(t), signPSS(t, p.Key)) })
	wantOutcome(t, verifyIntegrity(t, signed), "valid")
	tampered := bytes.Replace(signed, []byte("Technical signing"), []byte("Technical singing"), 1)
	wantOutcome(t, verifyIntegrity(t, tampered), "invalid")
}

// pssToken turns a token of the mock TSA into an RSASSA-PSS one, as issued
// by the TSA used for Qonto invoices.
func pssToken(t *testing.T, p testPKI, token []byte, corrupt bool) []byte {
	t.Helper()
	sd, e := parseCMS(token)
	if e != nil {
		t.Fatal(e)
	}
	sd.Signers[0].Algorithm = pssAlgorithm(t)
	sd.Signers[0].Signature = signPSS(t, p.Key)(mustASNSet(sd.Signers[0].Signed))
	if corrupt {
		sd.Signers[0].Signature[10] ^= 1
	}
	out, e := encodeCMS(sd)
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func TestPSSTimestampTokens(t *testing.T) {
	ctx := context.Background()
	tsa := pki(t, true)
	signer := pki(t, false)
	// Signature timestamp inside the CMS.
	mark := func(ctx context.Context, sig []byte) ([]byte, error) {
		h := sha256.Sum256(sig)
		ts := timestamp.Timestamp{HashAlgorithm: crypto.SHA256, HashedMessage: h[:], Time: time.Now().UTC(), SerialNumber: big.NewInt(5), Policy: asn1.ObjectIdentifier{1, 2, 3, 4}, Certificates: []*x509.Certificate{tsa.Root}, AddTSACertificate: true}
		resp, e := ts.CreateResponse(tsa.Cert, tsa.Key)
		if e != nil {
			return nil, e
		}
		var reply struct {
			Status asn1.RawValue
			Token  asn1.RawValue
		}
		asn1.Unmarshal(resp, &reply)
		return pssToken(t, tsa, reply.Token.FullBytes, false), nil
	}
	signed := padesRaw(t, testPDF(), func(d []byte) []byte { return detachedCMS(t, d, signer, mark) })
	r := verifyIntegrity(t, signed)
	wantOutcome(t, r, "valid")
	if len(r.Signatures) != 1 || len(r.Signatures[0].Timestamps) != 1 {
		t.Fatalf("timestamps %+v", r.Signatures)
	}
	// Document timestamp: a regular one, then its token re-signed with PSS
	// in place (the placeholder keeps its length).
	out, e := pdfTimestamp(ctx, testPDF(), mockTSA(t, tsa))
	if e != nil {
		t.Fatal(e)
	}
	envs, e := pdfEnvelopes(out)
	if e != nil || len(envs) != 1 {
		t.Fatal(envs, e)
	}
	original := []byte(hex.EncodeToString(envs[0].CMS))
	at := bytes.Index(bytes.ToLower(out), original)
	if at < 0 {
		t.Fatal("token not found in Contents")
	}
	for _, corrupt := range []bool{false, true} {
		replaced := []byte(hex.EncodeToString(pssToken(t, tsa, envs[0].CMS, corrupt)))
		doc := bytes.Clone(out)
		end := bytes.IndexByte(doc[at:], '>') + at
		if len(replaced) > end-at {
			t.Fatal("PSS token too large")
		}
		copy(doc[at:end], bytes.Repeat([]byte("0"), end-at))
		copy(doc[at:], replaced)
		v, e := Verify(ctx, doc, VerifyOptions{Policy: "integrity", Offline: true})
		if corrupt {
			if e == nil && v.Outcome == "valid" {
				t.Fatal("corrupt PSS document timestamp accepted")
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		wantOutcome(t, v, "valid")
		if len(v.Timestamps) != 1 {
			t.Fatal(v)
		}
	}
}

// Old Adobe self-signed credentials have a negative serial number.
func negativeSerialCert(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	serial := new(big.Int).SetBytes([]byte{0x7f, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77})
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "ADOBE SELF SIGNED"}, KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	// Same length, high bit set: the serial becomes negative. The certificate
	// self-signature breaks, which the integrity policy does not check.
	i := bytes.Index(der, []byte{0x02, 0x08, 0x7f, 0x11, 0x22})
	if i < 0 {
		t.Fatal("serial not found")
	}
	der[i+2] = 0x8f
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal("negative serial not parseable:", e)
	}
	if cert.SerialNumber.Sign() >= 0 {
		t.Fatal("serial not negative")
	}
	return cert, key
}

func TestPDFSignerWithNegativeSerialIsValidWithWarning(t *testing.T) {
	cert, key := negativeSerialCert(t)
	rsaAlg := pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSA, Parameters: asn1.NullRawValue}
	signed := padesRaw(t, testPDF(), func(d []byte) []byte {
		return signedAttrsCMS(t, d, cert, rsaAlg, func(b []byte) []byte {
			h := sha256.Sum256(b)
			s, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
			return s
		})
	})
	r := verifyIntegrity(t, signed)
	wantOutcome(t, r, "valid")
	if !strings.Contains(signatureWarnings(r), "seriale") {
		t.Fatalf("no warning: %q", signatureWarnings(r))
	}
}

func TestPDFTrailingWhitespaceAfterSignature(t *testing.T) {
	p := pki(t, false)
	signed := padesRaw(t, testPDF(), func(d []byte) []byte { return detachedCMS(t, d, p, nil) })
	for _, tail := range []string{"\n", "\r\n", " \r\n\t"} {
		r := verifyIntegrity(t, append(bytes.Clone(signed), tail...))
		wantOutcome(t, r, "valid")
		if r.Checks["latest_revision_covered"] != Passed {
			t.Fatalf("%q: %v", tail, r.Checks)
		}
	}
	for _, tail := range []string{"x", "\n%comment\n"} {
		wantOutcome(t, verifyIntegrity(t, append(bytes.Clone(signed), tail...)), "invalid")
	}
}

// appendDSSRevision adds DSS to the catalog and, when info is not empty, a
// new /Info dictionary object 60, like a validation tool saving its update.
func appendDSSRevision(t *testing.T, data []byte, info string, catalogExtra string) []byte {
	t.Helper()
	last := func(re string) string {
		m := regexp.MustCompile(re).FindAllStringSubmatch(string(data), -1)
		if len(m) == 0 {
			t.Fatal("missing", re)
		}
		return m[len(m)-1][1]
	}
	previous := last(`startxref\s+(\d+)`)
	size, _ := strconv.Atoi(last(`/Size (\d+)`))
	catalog := last(`(?s)\n1 0 obj\s*(.*?)\s*endobj`)
	infoRef := ""
	if m := regexp.MustCompile(`/Info (\d+ 0 R)`).FindAllStringSubmatch(string(data), -1); len(m) > 0 {
		infoRef = " /Info " + m[len(m)-1][1]
	}
	var b bytes.Buffer
	b.Write(data)
	root := b.Len()
	fmt.Fprintf(&b, "1 0 obj\n%s /DSS 61 0 R%s >>\nendobj\n", strings.TrimSuffix(catalog, ">>"), catalogExtra)
	infoAt := 0
	if info != "" {
		infoAt = b.Len()
		fmt.Fprintf(&b, "60 0 obj\n%s\nendobj\n", info)
		infoRef = " /Info 60 0 R"
	}
	dss := b.Len()
	b.WriteString("61 0 obj\n<< /Certs [] >>\nendobj\n")
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n1 1\n%010d 00000 n \n", root)
	if infoAt > 0 {
		fmt.Fprintf(&b, "60 2\n%010d 00000 n \n%010d 00000 n \n", infoAt, dss)
	} else {
		fmt.Fprintf(&b, "61 1\n%010d 00000 n \n", dss)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R%s /Prev %s >>\nstartxref\n%d\n%%%%EOF\n", max(size, 62), infoRef, previous, xref)
	return b.Bytes()
}

func TestDSSUpdateMayRefreshModDate(t *testing.T) {
	p := pki(t, false)
	base := testPDF()
	prev := regexp.MustCompile(`startxref\s+(\d+)`).FindAllSubmatch(base, -1)
	var w bytes.Buffer
	w.Write(base)
	infoAt := w.Len()
	w.WriteString("6 0 obj\n<< /Title (Certificato di prova) /Producer (Skia/PDF m158) /ModDate (D:20261219120638+01'00') >>\nendobj\n")
	xrefAt := w.Len()
	fmt.Fprintf(&w, "xref\n6 1\n%010d 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Info 6 0 R /Prev %s >>\nstartxref\n%d\n%%%%EOF\n", infoAt, prev[len(prev)-1][1], xrefAt)
	base = w.Bytes()
	signed := padesRaw(t, base, func(d []byte) []byte { return detachedCMS(t, d, p, nil) })
	const same = "/Title (Certificato di prova) /Producer (Skia/PDF m158)"
	for _, tc := range []struct {
		name, info string
		valid      bool
	}{
		{"same info", "", true},
		{"newer ModDate", "<< " + same + " /ModDate (D:20261219120639+01'00') >>", true},
		{"ModDate added", "<< " + same + " /ModDate (D:20261219120639+01'00') /CreationDate (D:2026) >>", false},
		{"Title changed", "<< /Title (Altro titolo) /Producer (Skia/PDF m158) /ModDate (D:20261219120639+01'00') >>", false},
		{"ModDate not a date", "<< " + same + " /ModDate 5 >>", false},
	} {
		r := verifyIntegrity(t, appendDSSRevision(t, signed, tc.info, ""))
		if tc.valid {
			wantOutcome(t, r, "valid")
			if r.Checks["validation_data_update"] != Passed {
				t.Fatalf("%s: %v", tc.name, r.Checks)
			}
		} else if r.Outcome != "invalid" {
			t.Fatalf("%s: outcome %s", tc.name, r.Outcome)
		}
	}
}

// A certification signature (DocuSign) references the catalog itself in
// /Reference /Data: reaching the catalog again through that path must not
// count the added DSS as a change.
func TestDSSUpdateCertificationReferencesCatalog(t *testing.T) {
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> /Perms << /DocMDP 5 0 R >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Annots [4 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Sig1) /Rect [0 0 0 0] /F 132 /P 3 0 R /V 5 0 R >>",
		"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P 2 /V /1.2 >> /Data 1 0 R >>] /ByteRange [0 0 0 0] /Contents <00> >>",
	}
	signed := buildPDF(objects, 0)
	for _, tc := range []struct {
		name, extra string
		ok          bool
	}{
		{"DSS only", "", true},
		{"DSS and an action", " /OpenAction [3 0 R /Fit]", false},
	} {
		out := appendDSSRevision(t, signed, "", tc.extra)
		ok, e := dssOnlyUpdate(out, int64(len(signed)))
		if ok != tc.ok {
			t.Fatalf("%s: ok %v, %v", tc.name, ok, e)
		}
	}
}

var pdfPasswordPad = []byte{
	0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
	0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
}

// encryptedSignedPDF writes a signed PDF encrypted with AES-128 (V 4, R 4)
// and an empty user password, as produced by many document services. The
// signature dictionary /Contents stays in clear, as PDF 32000-1 §7.6.1 says.
func encryptedSignedPDF(t *testing.T, p testPKI, encryptMetadata bool, tamper bool) []byte {
	t.Helper()
	id := bytes.Repeat([]byte{0x42}, 16)
	perms := int32(-1028)
	uperms := uint32(perms)
	rc4 := func(key, data []byte) []byte {
		c, e := rc4Cipher(key)
		if e != nil {
			t.Fatal(e)
		}
		out := make([]byte, len(data))
		c.XORKeyStream(out, data)
		return out
	}
	iterate := func(key, data []byte) []byte {
		data = rc4(key, data)
		for i := 1; i <= 19; i++ {
			k := bytes.Clone(key)
			for j := range k {
				k[j] ^= byte(i)
			}
			data = rc4(k, data)
		}
		return data
	}
	h := md5Sum(pdfPasswordPad)
	for i := 0; i < 50; i++ {
		h = md5Sum(h[:16])
	}
	o := iterate(h[:16], pdfPasswordPad)
	in := append(append(append(bytes.Clone(pdfPasswordPad), o...), byte(uperms), byte(uperms>>8), byte(uperms>>16), byte(uperms>>24)), id...)
	if !encryptMetadata {
		in = append(in, 0xff, 0xff, 0xff, 0xff)
	}
	key := md5Sum(in)
	for i := 0; i < 50; i++ {
		key = md5Sum(key[:16])
	}
	key = key[:16]
	u := append(iterate(key, md5Sum(append(bytes.Clone(pdfPasswordPad), id...))), make([]byte, 16)...)
	encrypt := func(num int, plain []byte) []byte {
		k := md5Sum(append(bytes.Clone(key), byte(num), byte(num>>8), byte(num>>16), 0, 0, 's', 'A', 'l', 'T'))
		return aesCBC(t, k[:16], plain)
	}
	str := func(num int, s string) string { return "<" + hex.EncodeToString(encrypt(num, []byte(s))) + ">" }
	content := encrypt(6, []byte("BT /F1 12 Tf 60 720 Td (Encrypted signing test) Tj ET"))
	encryptExtra := ""
	if !encryptMetadata {
		encryptExtra = " /EncryptMetadata false"
	}
	placeholder := "<" + strings.Repeat("0", 2*padesReserve) + ">"
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 6 0 R /Annots [4 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /FT /Sig /T " + str(4, "Sig1") + " /Rect [0 0 0 0] /F 132 /P 3 0 R /V 5 0 R >>",
		"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /M " + str(5, "D:20261219120000Z") + " /ByteRange [0 0000000000 0000000000 0000000000] /Contents " + placeholder + " >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Title " + str(7, "Documento cifrato") + " >>",
		"<< /Filter /Standard /V 4 /R 4 /Length 128 /CF << /StdCF << /CFM /AESV2 /AuthEvent /DocOpen /Length 16 >> >> /StmF /StdCF /StrF /StdCF /O <" + hex.EncodeToString(o) + "> /U <" + hex.EncodeToString(u) + "> /P " + strconv.Itoa(int(perms)) + encryptExtra + " >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.6\n")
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
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 7 0 R /Encrypt 8 0 R /ID [<%x> <%x>] >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, id, id, xref)
	out := b.Bytes()
	start := bytes.Index(out, []byte(placeholder))
	end := start + len(placeholder)
	br := fmt.Sprintf("[0 %010d %010d %010d]", start, end, len(out)-end)
	at := bytes.Index(out, []byte("[0 0000000000 0000000000 0000000000]"))
	copy(out[at:], br)
	digest := sha256.New()
	digest.Write(out[:start])
	digest.Write(out[end:])
	hex.Encode(out[start+1:], detachedCMS(t, digest.Sum(nil), p, nil))
	if tamper {
		i := bytes.Index(out, []byte("stream\n")) + len("stream\n")
		out[i+20] ^= 1
	}
	return out
}

func TestEncryptedAESPDFWithEmptyPassword(t *testing.T) {
	p := pki(t, false)
	for _, encryptMetadata := range []bool{true, false} {
		wantOutcome(t, verifyIntegrity(t, encryptedSignedPDF(t, p, encryptMetadata, false)), "valid")
		wantOutcome(t, verifyIntegrity(t, encryptedSignedPDF(t, p, encryptMetadata, true)), "invalid")
	}
}

func rc4Cipher(key []byte) (*cryptorc4.Cipher, error) { return cryptorc4.NewCipher(key) }
func md5Sum(b []byte) []byte                          { h := md5.Sum(b); return h[:] }
func aesCBC(t *testing.T, key, plain []byte) []byte {
	block, e := aes.NewCipher(key)
	if e != nil {
		t.Fatal(e)
	}
	pad := 16 - len(plain)%16
	plain = append(bytes.Clone(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, 16+len(plain))
	copy(out, bytes.Repeat([]byte{7}, 16))
	cipher.NewCBCEncrypter(block, out[:16]).CryptBlocks(out[16:], plain)
	return out
}

// The text report must say which check failed and show signature warnings:
// a 1024-bit signer used to print only "invalid".
func TestTextReportNamesFailedChecksAndWarnings(t *testing.T) {
	weak := pki(t, false)
	weak.Key, _ = rsa.GenerateKey(rand.Reader, 1024)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "WEAK SIGNER"}, KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: weak.Root.NotBefore, NotAfter: weak.Root.NotAfter}
	der, e := x509.CreateCertificate(rand.Reader, tpl, weak.Root, &weak.Key.PublicKey, weak.RootKey)
	if e != nil {
		t.Fatal(e)
	}
	weak.Cert, _ = x509.ParseCertificate(der)
	cert, key := negativeSerialCert(t)
	rsaAlg := pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSA, Parameters: asn1.NullRawValue}
	for _, tc := range []struct {
		name, want, outcome string
		data                []byte
	}{
		{"weak key", "key_strength", "invalid", padesRaw(t, testPDF(), func(d []byte) []byte { return detachedCMS(t, d, weak, nil) })},
		{"negative serial", "seriale", "valid", padesRaw(t, testPDF(), func(d []byte) []byte {
			return signedAttrsCMS(t, d, cert, rsaAlg, func(b []byte) []byte {
				h := sha256.Sum256(b)
				s, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
				return s
			})
		})},
	} {
		path := t.TempDir() + "/doc.pdf"
		if e := os.WriteFile(path, tc.data, 0600); e != nil {
			t.Fatal(e)
		}
		var out, errout bytes.Buffer
		Run(context.Background(), []string{"verify", "--policy", "integrity", "--offline", path}, &out, &errout)
		if !strings.Contains(out.String(), ": "+tc.outcome) || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s: report does not name %q:\n%s%s", tc.name, tc.want, out.String(), errout.String())
		}
	}
}

// padesEdited is padesRaw with the signature dictionary rewritten in place
// (same length) before the digest is taken: edit receives the prepared bytes.
func padesEdited(t *testing.T, input []byte, edit func([]byte), makeCMS func(digest []byte) []byte) []byte {
	t.Helper()
	p, e := preparePAdES(input, nil, strings.Repeat("X", 160), time.Now(), 0)
	if e != nil {
		t.Fatal(e)
	}
	out := bytes.Clone(p.data)
	edit(out)
	h := sha256.New()
	h.Write(out[:p.contentsStart])
	h.Write(out[p.contentsEnd:])
	hex.Encode(out[p.contentsStart+1:], makeCMS(h.Sum(nil)))
	return out
}

// certify turns the signature into a certification with DocMDP permission p.
func certify(t *testing.T, p int) func([]byte) {
	return func(b []byte) {
		name := []byte("/Name (" + strings.Repeat("X", 160) + ")")
		i := bytes.LastIndex(b, name)
		if i < 0 {
			t.Fatal("signature name not found")
		}
		ref := fmt.Sprintf("/Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P %d /V /1.2 >> >>]", p)
		copy(b[i:], append([]byte(ref), bytes.Repeat([]byte(" "), len(name)-len(ref))...))
	}
}

func checkCount(r Verification, check string, want Check) int {
	n := 0
	for _, s := range r.Signatures {
		if s.Checks[check] == want {
			n++
		}
	}
	return n
}

// Changes between two signatures: only a later valid signature (its field
// and widget) may be added, and a certification with P=1 allows none.
func TestChangesBetweenSignatures(t *testing.T) {
	ctx := context.Background()
	first, second := pki(t, false), pki(t, false)
	sign := func(p testPKI) func([]byte) []byte {
		return func(d []byte) []byte { return detachedCMS(t, d, p, nil) }
	}
	one := padesRaw(t, testPDF(), sign(first))
	two := padesRaw(t, one, sign(second))
	r := verifyIntegrity(t, two)
	wantOutcome(t, r, "valid")
	if r.Checks["revision_modifications"] != Passed || checkCount(r, "later_revisions", Passed) != 1 {
		t.Fatalf("two signatures: %v %+v", r.Checks, r.Signatures)
	}

	// A document timestamp, then a signature. (pdfsign cannot stamp a PDF
	// signed by this tool: it takes the zero padding of the earlier
	// signature for its own placeholder; the result is then refused.)
	tsa := pki(t, true)
	stamped, e := pdfTimestamp(ctx, testPDF(), mockTSA(t, tsa))
	if e != nil {
		t.Fatal(e)
	}
	r = verifyIntegrity(t, padesRaw(t, stamped, sign(first)))
	wantOutcome(t, r, "valid")
	if r.Checks["revision_modifications"] != Passed {
		t.Fatal(r.Checks)
	}

	// The first page rewritten after the first signature, then signed again.
	page := "<< /Length 41 >>\nstream\nBT /F1 12 Tf 60 720 Td (Altered) Tj ET\nendstream"
	changed := appendRevision(t, one, func(c string) string { return c }, map[int]string{4: page})
	r = verifyIntegrity(t, padesRaw(t, changed, sign(second)))
	wantOutcome(t, r, "invalid")
	if checkCount(r, "later_revisions", Failed) != 1 || r.Checks["revision_modifications"] != Failed {
		t.Fatalf("changed: %v %+v", r.Checks, r.Signatures)
	}
	if !strings.Contains(signatureWarnings(r), "Contents") {
		t.Fatalf("change not named: %q", signatureWarnings(r))
	}

	// A visible annotation added between the signatures.
	note := "<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] /Contents (nota) >>"
	annotated := appendRevision(t, one, func(c string) string { return c }, map[int]string{3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /Annots [40 0 R] >>", 40: note})
	wantOutcome(t, verifyIntegrity(t, padesRaw(t, annotated, sign(second))), "invalid")

	// Certification signatures: P=1 forbids even a later signature, P=2
	// allows it.
	for _, tc := range []struct {
		p       int
		outcome string
	}{{1, "invalid"}, {2, "valid"}} {
		certified := padesEdited(t, testPDF(), certify(t, tc.p), sign(first))
		wantOutcome(t, verifyIntegrity(t, certified), "valid")
		wantOutcome(t, verifyIntegrity(t, padesRaw(t, certified, sign(second))), tc.outcome)
	}
}

// Preflight of cosign and timestamp must refuse a PDF changed between its
// signatures (it used to pass as "revision analysis incomplete").
func TestPreflightRefusesChangesBetweenSignatures(t *testing.T) {
	first, second := pki(t, false), pki(t, false)
	one := padesRaw(t, testPDF(), func(d []byte) []byte { return detachedCMS(t, d, first, nil) })
	page := "<< /Length 41 >>\nstream\nBT /F1 12 Tf 60 720 Td (Altered) Tj ET\nendstream"
	changed := appendRevision(t, one, func(c string) string { return c }, map[int]string{4: page})
	two := padesRaw(t, changed, func(d []byte) []byte { return detachedCMS(t, d, second, nil) })
	if verifySucceeded(verifyIntegrity(t, two)) {
		t.Fatal("preflight accepted a document changed between signatures")
	}
}

// Found in review of the fix: valid documents the revision comparison or
// the DSS builder mishandled.
func TestReviewedRevisionCases(t *testing.T) {
	p, q := pki(t, false), pki(t, false)
	sign1 := func(b []byte) []byte {
		return padesRaw(t, b, func(d []byte) []byte { return detachedCMS(t, d, p, nil) })
	}
	sign2 := func(b []byte) []byte {
		return padesRaw(t, b, func(d []byte) []byte { return detachedCMS(t, d, q, nil) })
	}
	valid := func(name string, b []byte) {
		t.Helper()
		r := verifyIntegrity(t, b)
		if r.Outcome != "valid" || !verifySucceeded(r) {
			t.Fatalf("%s: %s %v %q %q", name, r.Outcome, r.Checks, signatureWarnings(r), r.Warnings)
		}
	}
	basic := []string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", "<< /Type /Page /Parent 2 0 R /Resources << >> /MediaBox [0 0 612 792] >>"}

	// A long bookmark chain (linked by /Next) must not exceed the depth limit.
	objs := append([]string{}, basic...)
	objs[0] = "<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>"
	objs = append(objs, "<< /Type /Outlines /First 5 0 R /Last 504 0 R /Count 500 >>")
	for j := 5; j <= 504; j++ {
		links := ""
		if j > 5 {
			links += fmt.Sprintf("/Prev %d 0 R ", j-1)
		}
		if j < 504 {
			links += fmt.Sprintf("/Next %d 0 R ", j+1)
		}
		objs = append(objs, fmt.Sprintf("<< /Title (Section %d) /Parent 4 0 R /Dest [3 0 R /Fit] %s>>", j, links))
	}
	one := sign1(buildPDF(objs, 0))
	valid("bookmarks", sign2(one))
	c, f, dir := integrationCLI(t)
	path := dir + "/bookmarks.pdf"
	os.WriteFile(path, one, 0600)
	if e := executeOperation(c, "cosign", "--format", "pades", path); e != nil || f.calls["pkcs7signhash"] != 1 {
		t.Fatalf("cosign: %v calls %v", e, f.calls)
	}

	// The DSS revision creates /Info holding only ModDate.
	base := sign1(buildPDF(basic, 0))
	valid("info created", appendDSSRevision(t, base, "<< /ModDate (D:20261219120000Z) >>", ""))
	if r := verifyIntegrity(t, appendDSSRevision(t, base, "<< /ModDate (D:20261219120000Z) /Title (X) >>", "")); r.Outcome != "invalid" {
		t.Fatal("info with a title accepted", r.Checks)
	}

	// A second signature in a grouped field, or filling an empty field and
	// making it read only.
	for _, n := range []string{"plain", "grouped", "field", "readonly", "other flag"} {
		root := "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R 7 0 R] /SigFlags 3 >> >>"
		widget := "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Second) /Rect [0 0 0 0] /P 3 0 R /F 132 "
		page := "<< /Type /Page /Parent 2 0 R /Resources << >> /MediaBox [0 0 612 792] /Annots [5 0 R 7 0 R] >>"
		placeholder := "<" + strings.Repeat("0", 2*padesReserve) + ">"
		sig := "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 0000000000 0000000000 0000000000] /Contents " + placeholder + " >>"
		extra := map[int]string{6: sig, 7: widget + "/V 6 0 R >>", 3: page}
		first := base
		if n == "grouped" {
			root = strings.Replace(root, "7 0 R", "8 0 R", 1)
			extra[8] = "<< /T (Group) /Kids [7 0 R] >>"
			extra[7] = widget + "/Parent 8 0 R /V 6 0 R >>"
		}
		if n == "field" || n == "readonly" || n == "other flag" {
			obj := append([]string{}, basic...)
			obj[0] = "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>"
			obj[2] = strings.Replace(page, "5 0 R 7 0 R", "4 0 R", 1)
			obj = append(obj, widget+">>")
			first = sign1(buildPDF(obj, 0))
			root = strings.Replace(root, "5 0 R 7 0 R", "4 0 R 6 0 R", 1)
			flag := map[string]string{"readonly": "/Ff 1 ", "other flag": "/Ff 2 "}[n]
			extra = map[int]string{7: sig, 4: widget + flag + "/V 7 0 R >>"}
		}
		out := appendRevision(t, first, func(string) string { return root }, extra)
		start := bytes.LastIndex(out, []byte(placeholder))
		end := start + len(placeholder)
		at := bytes.LastIndex(out, []byte("[0 0000000000 0000000000 0000000000]"))
		copy(out[at:], fmt.Sprintf("[0 %010d %010d %010d]", start, end, len(out)-end))
		h := sha256.New()
		h.Write(out[:start])
		h.Write(out[end:])
		hex.Encode(out[start+1:], detachedCMS(t, h.Sum(nil), q, nil))
		if n == "other flag" {
			if r := verifyIntegrity(t, out); r.Outcome != "invalid" {
				t.Fatal("other field flag accepted", r.Checks)
			}
			continue
		}
		valid(n, out)
	}
}

// A PSS signature timestamp must still bring its TSA chain into the DSS.
func TestDSSIncludesPSSTimestampChain(t *testing.T) {
	counts := map[bool]int{}
	for _, pss := range []bool{false, true} {
		c, f, dir := integrationCLI(t)
		tsa := pki(t, true)
		orig := mockTSA(t, tsa)
		signer, fetch, _ := ltvPKI(t)
		f.signer = signer
		c.revocationFetch = fetch
		f.tsa = TSAClient{Request: func(ctx context.Context, b []byte) ([]byte, error) {
			raw, e := orig.Request(ctx, b)
			if !pss || e != nil {
				return raw, e
			}
			var reply struct{ Status, Token asn1.RawValue }
			if _, e := asn1.Unmarshal(raw, &reply); e != nil {
				return nil, e
			}
			reply.Token = asn1.RawValue{FullBytes: pssToken(t, tsa, reply.Token.FullBytes, false)}
			return asn1.Marshal(reply)
		}}
		path := dir + "/input.pdf"
		os.WriteFile(path, testPDFWithInfo(), 0600)
		if e := executeOperation(c, "sign", "--format", "pades", "--timestamp", "required", path); e != nil {
			t.Fatal(e)
		}
		r, _ := signedOutput(t, dir, "input.signed.pdf")
		counts[pss] = r.Trailer().Key("Root").Key("DSS").Key("Certs").Len()
	}
	if counts[true] != counts[false] {
		t.Fatalf("DSS certificates: RSA %d, PSS %d", counts[false], counts[true])
	}
}
