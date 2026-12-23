package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"sort"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

var oidCounter = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 6}
var oidTimestamp = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
var oidSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
var oidSigningCert = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
var oidTSTInfo = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
var oidTSD = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 31}

type cmsOuter struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"explicit,tag:0"`
}
type cmsContent struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
}
type cmsSigned struct {
	Version      int
	Digests      []pkix.AlgorithmIdentifier `asn1:"set"`
	Content      cmsContent
	Certificates asn1.RawValue `asn1:"optional,tag:0"`
	CRLs         asn1.RawValue `asn1:"optional,tag:1"`
	Signers      []cmsSigner   `asn1:"set"`
}
type issuerSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}
type cmsSigner struct {
	Version   int
	Issuer    issuerSerial
	Digest    pkix.AlgorithmIdentifier
	Signed    []cmsAttribute `asn1:"optional,tag:0"`
	Algorithm pkix.AlgorithmIdentifier
	Signature []byte
	Unsigned  []cmsAttribute `asn1:"optional,tag:1"`
}
type cmsAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

func fingerprint(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func parseCMS(data []byte) (cmsSigned, error) {
	var sd cmsSigned
	der, end, e := normaliseBER(data, 0, 0)
	if e != nil || end != len(data) {
		return sd, fail(5, "cms", "contenitore CMS troncato o dati finali inattesi")
	}
	if e := validateCMSWire(data, 0); e != nil {
		return sd, e
	}
	var outer cmsOuter
	if rest, e := asn1.Unmarshal(der, &outer); e != nil || len(rest) != 0 || !outer.Type.Equal(pkcs7.OIDSignedData) {
		return sd, fail(5, "cms", "contenitore CMS non valido")
	}
	if rest, e := asn1.Unmarshal(outer.Content.Bytes, &sd); e != nil || len(rest) != 0 || len(sd.Signers) == 0 || len(sd.Signers) > 64 {
		return sd, fail(5, "cms", "firme CMS non supportate o assenti")
	}
	for _, si := range sd.Signers {
		if !canonicalAttributes(si.Signed) {
			return sd, fail(5, "signed_attributes", "signed attributes non canonici sul file")
		}
	}
	return sd, nil
}

// OtherRevocationInfoFormat (e.g. embedded OCSP, CMS v5) is preserved by our
// container parser. The crypto library accepts only CRLs; strip this unsigned
// field from the temporary verification view, never from published originals.
func cryptoCMS(data []byte) (*pkcs7.PKCS7, error) {
	sd, e := parseCMS(data)
	if e != nil {
		return nil, e
	}
	sd.CRLs = asn1.RawValue{}
	der, e := encodeCMS(sd)
	if e != nil {
		return nil, e
	}
	return pkcs7.Parse(der)
}

func normaliseBER(b []byte, start, depth int) ([]byte, int, error) {
	budget := maxBERObjects
	return normaliseBERNode(b, start, depth, &budget)
}

const maxBERObjects = 100_000

func berObjectCount(b []byte) (int, error) {
	budget := maxBERObjects
	_, end, e := normaliseBERNode(b, 0, 0, &budget)
	if e != nil || end != len(b) {
		return 0, fail(5, "cms", "contenitore CMS non valido")
	}
	return maxBERObjects - budget, nil
}
func normaliseBERNode(b []byte, start, depth int, budget *int) ([]byte, int, error) {
	*budget = *budget - 1
	if *budget < 0 {
		return nil, 0, fail(5, "ber", "troppi oggetti ASN.1")
	}
	if depth > 64 || start < 0 || start+2 > len(b) {
		return nil, 0, fail(5, "ber", "ASN.1 non valido")
	}
	i := start + 1
	if b[start]&31 == 31 {
		for n := 0; ; n++ {
			if i >= len(b) || n > 5 {
				return nil, 0, fail(5, "ber", "tag ASN.1 non valido")
			}
			v := b[i]
			i++
			if v&128 == 0 {
				break
			}
		}
	}
	tag := append([]byte(nil), b[start:i]...)
	if i >= len(b) {
		return nil, 0, fail(5, "ber", "lunghezza ASN.1 mancante")
	}
	l := b[i]
	i++
	indefinite := l == 128
	n := int(l)
	if l > 128 {
		count := int(l & 127)
		if count > 4 || i+count > len(b) {
			return nil, 0, fail(5, "ber", "lunghezza ASN.1 non valida")
		}
		n = 0
		for j := 0; j < count; j++ {
			n = n*256 + int(b[i])
			i++
		}
	}
	if indefinite && b[start]&32 == 0 {
		return nil, 0, fail(5, "ber", "valore primitivo indefinito")
	}
	if !indefinite && n > len(b)-i {
		return nil, 0, fail(5, "ber", "ASN.1 troncato")
	}
	end := i + n
	var content []byte
	if b[start]&32 != 0 {
		for {
			if indefinite {
				if i+2 > len(b) {
					return nil, 0, fail(5, "ber", "ASN.1 troncato")
				}
				if b[i] == 0 && b[i+1] == 0 {
					i += 2
					break
				}
			} else if i == end {
				break
			} else if i > end {
				return nil, 0, fail(5, "ber", "ASN.1 fuori dai limiti")
			}
			child, next, e := normaliseBERNode(b, i, depth+1, budget)
			if e != nil {
				return nil, 0, e
			}
			i = next
			if b[start] == 0x24 {
				var octets []byte
				if rest, e := asn1.Unmarshal(child, &octets); e != nil || len(rest) != 0 {
					return nil, 0, fail(5, "ber", "OCTET STRING composto non valido")
				}
				content = append(content, octets...)
			} else {
				content = append(content, child...)
			}
		}
		if b[start] == 0x24 {
			tag = []byte{4}
		}
	} else {
		content = append([]byte(nil), b[i:end]...)
		i = end
	}
	result := append([]byte(nil), tag...)
	n = len(content)
	if n < 128 {
		result = append(result, byte(n))
	} else {
		var lens []byte
		for v := n; v > 0; v >>= 8 {
			lens = append([]byte{byte(v)}, lens...)
		}
		result = append(result, byte(128+len(lens)))
		result = append(result, lens...)
	}
	return append(result, content...), i, nil
}

func berEnd(b []byte, start, depth int) (int, error) {
	if depth > 64 || start < 0 || start+2 > len(b) {
		return 0, fail(5, "ber", "ASN.1 non valido")
	}
	i := start + 1
	if b[start]&31 == 31 {
		for n := 0; ; n++ {
			if i >= len(b) || n > 5 {
				return 0, fail(5, "ber", "tag ASN.1 non valido")
			}
			v := b[i]
			i++
			if v&128 == 0 {
				break
			}
		}
	}
	if i >= len(b) {
		return 0, fail(5, "ber", "lunghezza ASN.1 mancante")
	}
	l := b[i]
	i++
	if l == 128 {
		if b[start]&32 == 0 {
			return 0, fail(5, "ber", "lunghezza indefinita su valore primitivo")
		}
		for {
			if i+2 > len(b) {
				return 0, fail(5, "ber", "ASN.1 troncato")
			}
			if b[i] == 0 && b[i+1] == 0 {
				return i + 2, nil
			}
			var e error
			i, e = berEnd(b, i, depth+1)
			if e != nil {
				return 0, e
			}
		}
	}
	n := int(l)
	if l&128 != 0 {
		count := int(l & 127)
		if count == 0 || count > 4 || i+count > len(b) {
			return 0, fail(5, "ber", "lunghezza ASN.1 non valida")
		}
		n = 0
		for j := 0; j < count; j++ {
			n = n*256 + int(b[i])
			i++
		}
	}
	if n > len(b)-i {
		return 0, fail(5, "ber", "ASN.1 troncato")
	}
	return i + n, nil
}
func encodeCMS(sd cmsSigned) ([]byte, error) {
	b, e := asn1.Marshal(sd)
	if e != nil {
		return nil, e
	}
	return asn1.Marshal(cmsOuter{pkcs7.OIDSignedData, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: b}})
}
func attr(oid asn1.ObjectIdentifier, value any) (cmsAttribute, error) {
	b, e := asn1.Marshal(value)
	return cmsAttribute{oid, asn1.RawValue{Class: 0, Tag: 17, IsCompound: true, Bytes: b}}, e
}
func rawAttr(oid asn1.ObjectIdentifier, der []byte) cmsAttribute {
	return cmsAttribute{oid, asn1.RawValue{Class: 0, Tag: 17, IsCompound: true, Bytes: der}}
}
func contentBytes(sd cmsSigned) ([]byte, error) {
	if len(sd.Content.Content.Bytes) == 0 {
		return nil, fail(5, "detached", "CMS detached: occorrono i dati originali")
	}
	var b []byte
	rest, e := asn1.Unmarshal(sd.Content.Content.Bytes, &b)
	if e != nil || len(rest) != 0 {
		return nil, fail(5, "content", "contenuto CMS non valido")
	}
	return b, nil
}
func signerCert(si cmsSigner, certs []*x509.Certificate) *x509.Certificate {
	var matches []*x509.Certificate
	seen := map[string]bool{}
	for _, c := range certs {
		if c.SerialNumber.Cmp(si.Issuer.Serial) == 0 && bytes.Equal(c.RawIssuer, si.Issuer.Issuer.FullBytes) {
			if !seen[string(c.Raw)] {
				seen[string(c.Raw)] = true
				matches = append(matches, c)
			}
		}
	}
	if len(matches) == 1 {
		return matches[0]
	}
	if len(matches) == 0 {
		return nil
	}
	// Disambiguate colliding issuer+serial certificates using the signed
	// certificate binding (signingCertificateV2 / signingCertificate).
	if bindingPresent(si) {
		var bound []*x509.Certificate
		for _, c := range matches {
			if validateBinding(si, c) == nil {
				bound = append(bound, c)
			}
		}
		if len(bound) == 1 {
			return bound[0]
		}
	}
	return nil
}

// hasIssuerSerialCollision reports whether certs contains two distinct
// certificates sharing the same (RawIssuer, SerialNumber).
func hasIssuerSerialCollision(certs []*x509.Certificate) bool {
	seen := map[string][]byte{}
	for _, c := range certs {
		key := string(c.RawIssuer) + "|" + c.SerialNumber.String()
		if prev, ok := seen[key]; ok && !bytes.Equal(prev, c.Raw) {
			return true
		}
		seen[key] = c.Raw
	}
	return false
}
func signatureID(si cmsSigner, cert *x509.Certificate, parent string) string {
	h := sha256.New()
	for _, b := range [][]byte{[]byte("aruba-sign/signature-id/v1"), []byte(parent), cert.Raw, mustASNSet(si.Signed), si.Signature} {
		binary.Write(h, binary.BigEndian, uint64(len(b)))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// RFC 5652 requires DER SET order on the wire, even though the field has [0].
func canonicalAttributes(attrs []cmsAttribute) bool {
	if len(attrs) == 0 {
		return true
	}
	wire, e := asn1.MarshalWithParams(attrs, "tag:0")
	if e != nil {
		return false
	}
	canonical := mustASNSet(attrs)
	canonical[0] = 0xa0
	return bytes.Equal(wire, canonical)
}
func mustASNSet(attrs []cmsAttribute) []byte { b, _ := asn1.MarshalWithParams(attrs, "set"); return b }
func appendCertificate(sd *cmsSigned, cert *x509.Certificate) {
	if bytes.Contains(sd.Certificates.Bytes, cert.Raw) {
		return
	}
	sd.Certificates = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: append(bytes.Clone(sd.Certificates.Bytes), cert.Raw...)}
}

type HashSigner func(context.Context, []byte) ([]byte, error)
type TokenMaker func(context.Context, []byte) ([]byte, error)

func counterSignature(ctx context.Context, data []byte, target string, cert *x509.Certificate, sign HashSigner, mark TokenMaker) ([]byte, error) {
	if target != "all" {
		if e := uniqueSignatureTarget(ctx, data, target); e != nil {
			return nil, e
		}
	}
	sd, e := parseCMS(data)
	if e != nil {
		return nil, e
	}
	p, e := cryptoCMS(data)
	if e != nil {
		return nil, fail(5, "cms", "certificati CMS non leggibili")
	}
	if target == "" {
		return nil, fail(2, "target", "indicare --signature o --all-signatures")
	}
	found := 0
	var walk func([]cmsSigner, string, int) ([]cmsSigner, error)
	walk = func(signers []cmsSigner, parent string, depth int) ([]cmsSigner, error) {
		if depth > 8 {
			return nil, fail(5, "depth", "troppe controfirme annidate")
		}
		for i := range signers {
			c := signerCert(signers[i], p.Certificates)
			if c == nil {
				return nil, fail(5, "certificate", "certificato firmatario mancante")
			}
			id := signatureID(signers[i], c, parent)
			for j, a := range signers[i].Unsigned {
				if a.Type.Equal(oidCounter) {
					var children []cmsSigner
					der, _ := asn1.Marshal(a.Value)
					if _, e := asn1.UnmarshalWithParams(der, &children, "set"); e != nil {
						return nil, fail(5, "counter", "controfirme non valide")
					}
					children, e = walk(children, id, depth+1)
					if e != nil {
						return nil, e
					}
					b, _ := asn1.MarshalWithParams(children, "set")
					var raw asn1.RawValue
					asn1.Unmarshal(b, &raw)
					signers[i].Unsigned[j].Value = raw
				}
			}
			if target != id && !(target == "all" && depth == 0) {
				continue
			}
			found++
			si, e := newCounter(ctx, signers[i].Signature, cert, sign, mark)
			if e != nil {
				return nil, e
			}
			b, e := asn1.Marshal(si)
			if e != nil {
				return nil, e
			}
			added := false
			for j, a := range signers[i].Unsigned {
				if a.Type.Equal(oidCounter) {
					signers[i].Unsigned[j].Value.Bytes = append(bytes.Clone(a.Value.Bytes), b...)
					signers[i].Unsigned[j].Value.FullBytes = nil
					added = true
					break
				}
			}
			if !added {
				signers[i].Unsigned = append(signers[i].Unsigned, rawAttr(oidCounter, b))
			}
		}
		return signers, nil
	}
	sd.Signers, e = walk(sd.Signers, "", 0)
	if e != nil {
		return nil, e
	}
	if found == 0 {
		return nil, fail(2, "target", "firma selezionata non trovata")
	}
	appendCertificate(&sd, cert)
	return encodeCMS(sd)
}
func newCounter(ctx context.Context, parent []byte, cert *x509.Certificate, sign HashSigner, mark TokenMaker) (cmsSigner, error) {
	si := cmsSigner{Version: 1, Issuer: issuerSerial{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber}, Digest: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}, Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSASHA256}}
	if cert.PublicKeyAlgorithm != x509.RSA {
		return si, fail(8, "algorithm", "controfirma remota attualmente disponibile per RSA")
	}
	digest := sha256.Sum256(parent)
	md, _ := attr(pkcs7.OIDAttributeMessageDigest, digest[:])
	st, _ := attr(pkcs7.OIDAttributeSigningTime, time.Now().UTC())
	binding, _ := signingCertAttribute(cert)
	si.Signed = []cmsAttribute{md, st, binding}
	sort.Slice(si.Signed, func(i, j int) bool {
		a, _ := asn1.Marshal(si.Signed[i])
		b, _ := asn1.Marshal(si.Signed[j])
		return bytes.Compare(a, b) < 0
	})
	h := sha256.Sum256(mustASNSet(si.Signed))
	var e error
	si.Signature, e = sign(ctx, h[:])
	if e != nil {
		return si, e
	}
	if mark != nil {
		token, e := mark(ctx, si.Signature)
		if e != nil {
			// The countersignature exists at Aruba: losing it to a failed mark
			// must not invite a retry that signs again.
			if remoteOutcomeUnknown(e) {
				return si, e
			}
			return si, issuedNotSaved("controfirma emessa ma scartata, la marca richiesta non è arrivata", e)
		}
		si.Unsigned = append(si.Unsigned, rawAttr(oidTimestamp, token))
	}
	return si, nil
}

type essCert struct {
	Algorithm pkix.AlgorithmIdentifier `asn1:"optional"`
	Hash      []byte
	Issuer    asn1.RawValue `asn1:"optional"`
}
type signingCertV2 struct{ Certs []essCert }

func signingCertAttribute(cert *x509.Certificate) (cmsAttribute, error) {
	h := sha256.Sum256(cert.Raw)
	return attr(oidSigningCertV2, signingCertV2{Certs: []essCert{{Hash: h[:]}}})
}

func validateESSIssuerSerial(raw asn1.RawValue, cert *x509.Certificate) error {
	if len(raw.FullBytes) == 0 {
		return nil
	}
	// RFC 5035 §4: IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }
	// Use derSequence so extra trailing fields cannot slip past encoding/asn1.
	fields, ok := derSequence(raw.FullBytes)
	if !ok || len(fields) != 2 {
		return fail(5, "binding", "campo issuerSerial non valido")
	}
	names, ok := derSequence(fields[0].FullBytes)
	if !ok || len(names) != 1 {
		return fail(5, "binding", "campo issuer in issuerSerial deve contenere esclusivamente il directoryName dell'emittente")
	}
	gn := names[0]
	if gn.Class != asn1.ClassContextSpecific || gn.Tag != 4 || !gn.IsCompound {
		return fail(5, "binding", "campo issuer in issuerSerial deve essere un directoryName")
	}
	// Validate the enclosed X.501 Name structurally (RFC 5280 §4.1.2.4) even
	// when cert == nil (e.g. additional ESSCertIDv2 references beyond signer).
	if !validateX501Name(gn.Bytes) {
		return fail(5, "binding", "directoryName in issuerSerial non valido")
	}
	if fields[1].Class != asn1.ClassUniversal || fields[1].Tag != asn1.TagInteger || fields[1].IsCompound {
		return fail(5, "binding", "seriale in issuerSerial non valido")
	}
	var serial *big.Int
	if rest, e := asn1.Unmarshal(fields[1].FullBytes, &serial); e != nil || len(rest) != 0 || serial == nil {
		return fail(5, "binding", "seriale in issuerSerial non valido")
	}
	if cert == nil {
		return nil
	}
	if serial.Cmp(cert.SerialNumber) != 0 {
		return fail(5, "binding", "seriale in issuerSerial non corrispondente al certificato")
	}
	if !bytes.Equal(gn.Bytes, cert.RawIssuer) {
		return fail(5, "binding", "issuer in issuerSerial non corrispondente al certificato")
	}
	return nil
}

// validateX501Name checks RFC 5280 §4.1.2.4: Name is a non-empty RDNSequence
// where each RelativeDistinguishedName is a non-empty SET OF
// AttributeTypeAndValue, and each AttributeTypeAndValue is a SEQUENCE of
// exactly two elements: { type OBJECT IDENTIFIER, value ANY }.
func validateX501Name(b []byte) bool {
	rdns, ok := derSequence(b)
	if !ok || len(rdns) == 0 {
		return false
	}
	for _, rdn := range rdns {
		if rdn.Class != asn1.ClassUniversal || rdn.Tag != asn1.TagSet || !rdn.IsCompound || len(rdn.Bytes) == 0 {
			return false
		}
		count := 0
		for rest := rdn.Bytes; len(rest) > 0; {
			var atv asn1.RawValue
			var e error
			rest, e = asn1.Unmarshal(rest, &atv)
			if e != nil {
				return false
			}
			count++
			parts, ok := derSequence(atv.FullBytes)
			if !ok || len(parts) != 2 {
				return false
			}
			if parts[0].Class != asn1.ClassUniversal || parts[0].Tag != asn1.TagOID || parts[0].IsCompound {
				return false
			}
			var oid asn1.ObjectIdentifier
			if r, e := asn1.Unmarshal(parts[0].FullBytes, &oid); e != nil || len(r) != 0 {
				return false
			}
		}
		if count == 0 {
			return false
		}
	}
	return true
}

func validateBinding(si cmsSigner, cert *x509.Certificate) error {
	for _, a := range si.Signed {
		if a.Type.Equal(oidSigningCert) {
			var binding struct {
				Certs []struct {
					Hash   []byte
					Issuer asn1.RawValue `asn1:"optional"`
				}
			}
			if rest, e := asn1.Unmarshal(a.Value.Bytes, &binding); e != nil || len(rest) != 0 || len(binding.Certs) == 0 {
				return fail(5, "binding", "attributo signingCertificate non valido")
			}
			h := sha1.Sum(cert.Raw)
			if !bytes.Equal(h[:], binding.Certs[0].Hash) {
				return fail(5, "binding", "certificato non corrispondente a signingCertificate")
			}
			if e := validateESSIssuerSerial(binding.Certs[0].Issuer, cert); e != nil {
				return e
			}
		}
		if a.Type.Equal(oidSigningCertV2) {
			var binding signingCertV2
			if rest, e := asn1.Unmarshal(a.Value.Bytes, &binding); e != nil || len(rest) != 0 || len(binding.Certs) == 0 {
				return fail(5, "binding", "attributo signingCertificateV2 non valido")
			}
			ref := binding.Certs[0]
			alg := crypto.SHA256
			if len(ref.Algorithm.Algorithm) > 0 {
				var e error
				alg, e = hashAlgorithm(ref.Algorithm.Algorithm)
				if e != nil {
					return e
				}
			}
			h := alg.New()
			h.Write(cert.Raw)
			if !bytes.Equal(h.Sum(nil), ref.Hash) {
				return fail(5, "binding", "certificato non corrispondente a signingCertificateV2")
			}
			if e := validateESSIssuerSerial(ref.Issuer, cert); e != nil {
				return e
			}
		}
	}
	return nil // Basic CMS may not be CAdES: profile is reported separately.
}

func bindingPresent(si cmsSigner) bool {
	for _, a := range si.Signed {
		if a.Type.Equal(oidSigningCertV2) || a.Type.Equal(oidSigningCert) {
			return true
		}
	}
	return false
}
func hashAlgorithm(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	for _, v := range []struct {
		o asn1.ObjectIdentifier
		h crypto.Hash
	}{{pkcs7.OIDDigestAlgorithmSHA256, crypto.SHA256}, {pkcs7.OIDDigestAlgorithmSHA384, crypto.SHA384}, {pkcs7.OIDDigestAlgorithmSHA512, crypto.SHA512}, {pkcs7.OIDDigestAlgorithmSHA1, crypto.SHA1}} {
		if oid.Equal(v.o) {
			return v.h, nil
		}
	}
	return 0, fail(8, "algorithm", "algoritmo digest non supportato")
}
func addCMSTimestamp(ctx context.Context, data []byte, target string, makeToken TokenMaker) ([]byte, error) {
	if target != "all" {
		if e := uniqueSignatureTarget(ctx, data, target); e != nil {
			return nil, e
		}
	}
	sd, e := parseCMS(data)
	if e != nil {
		return nil, e
	}
	p, e := cryptoCMS(data)
	if e != nil {
		return nil, e
	}
	found := 0
	var walk func([]cmsSigner, string, int) error
	walk = func(signers []cmsSigner, parent string, depth int) error {
		if depth > 8 {
			return fail(5, "depth", "troppe controfirme annidate")
		}
		for i := range signers {
			c := signerCert(signers[i], p.Certificates)
			if c == nil {
				return fail(5, "certificate", "certificato firmatario mancante")
			}
			id := signatureID(signers[i], c, parent)
			for j, a := range signers[i].Unsigned {
				if !a.Type.Equal(oidCounter) {
					continue
				}
				var children []cmsSigner
				der, err := asn1.Marshal(a.Value)
				if err != nil {
					return err
				}
				if rest, err := asn1.UnmarshalWithParams(der, &children, "set"); err != nil || len(rest) != 0 {
					return fail(5, "counter", "controfirme non valide")
				}
				if err := walk(children, id, depth+1); err != nil {
					return err
				}
				b, err := asn1.MarshalWithParams(children, "set")
				if err != nil {
					return err
				}
				var raw asn1.RawValue
				if _, err := asn1.Unmarshal(b, &raw); err != nil {
					return err
				}
				signers[i].Unsigned[j].Value = raw
			}
			if target != id && !(target == "all" && depth == 0) {
				continue
			}
			for _, a := range signers[i].Unsigned {
				if a.Type.Equal(oidTimestamp) {
					return fail(2, "timestamp_exists", "firma già marcata; rinnovo LTA non implementato")
				}
			}
			token, err := makeToken(ctx, signers[i].Signature)
			if err != nil {
				return err
			}
			signers[i].Unsigned = append(signers[i].Unsigned, rawAttr(oidTimestamp, token))
			found++
		}
		return nil
	}
	if e := walk(sd.Signers, "", 0); e != nil {
		return nil, e
	}
	if found == 0 {
		return nil, fail(2, "target", "firma da marcare non trovata")
	}
	return encodeCMS(sd)
}

func uniqueSignatureTarget(ctx context.Context, data []byte, target string) error {
	r, e := Verify(ctx, data, VerifyOptions{Policy: "integrity", Offline: true})
	if e != nil {
		return e
	}
	if !verifySucceeded(r) {
		return fail(5, "preflight", "firma da modificare non valida")
	}
	matches := 0
	var walk func([]SignatureReport)
	walk = func(ss []SignatureReport) {
		for _, s := range ss {
			if s.ID == target {
				matches++
			}
			walk(s.CounterSignatures)
		}
	}
	walk(r.Signatures)
	if matches != 1 {
		return fail(2, "target", "ID firma assente o ambiguo; usare un target univoco o --all-signatures")
	}
	return nil
}
func checkToken(token, data []byte) (*timestamp.Timestamp, error) {
	t, e := parseTimestampToken(token)
	if e != nil {
		return nil, fail(5, "timestamp", "firma del token temporale non valida")
	}
	if len(t.Certificates) == 0 {
		return nil, fail(5, "timestamp", "certificato TSA mancante")
	}
	h := t.HashAlgorithm
	if !h.Available() {
		return nil, fail(8, "timestamp", "algoritmo marca non supportato")
	}
	d := h.New()
	d.Write(data)
	if !bytes.Equal(t.HashedMessage, d.Sum(nil)) {
		return nil, fail(5, "timestamp_binding", "impronta della marca non corrispondente")
	}
	return t, nil
}

func embeddedOCSP(sd cmsSigned) [][]byte {
	var evidence [][]byte
	rest := sd.CRLs.Bytes
	for len(rest) > 0 {
		var raw asn1.RawValue
		var e error
		rest, e = asn1.Unmarshal(rest, &raw)
		if e != nil {
			break
		}
		if raw.Class != 2 || raw.Tag != 1 {
			continue
		}
		raw.Class = 0
		raw.Tag = 16
		raw.FullBytes = nil
		b, _ := asn1.Marshal(raw)
		var other struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		if _, e = asn1.Unmarshal(b, &other); e != nil {
			continue
		}
		if other.OID.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 16, 2}) {
			evidence = append(evidence, other.Value.FullBytes)
		}
		if other.OID.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}) {
			type rb struct {
				OID   asn1.ObjectIdentifier
				Value []byte
			}
			envelope := struct {
				Status   asn1.Enumerated
				Response rb `asn1:"explicit,tag:0"`
			}{0, rb{other.OID, other.Value.FullBytes}}
			wire, e := asn1.Marshal(envelope)
			if e == nil {
				evidence = append(evidence, wire)
			}
		}
	}
	return evidence
}
