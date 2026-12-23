package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"sort"
	"time"

	"github.com/digitorus/pkcs7"
)

var (
	oidArchiveTimestampV1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 27}
	oidArchiveTimestampV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 48}
	oidArchiveTimestampV3 = asn1.ObjectIdentifier{0, 4, 0, 1733, 2, 4}
	oidCAdESLTV           = asn1.ObjectIdentifier{0, 4, 0, 1733, 2, 2}
)

// cosignObjectHeadroom reserves ASN.1 object budget below maxBERObjects so
// adding a SignerInfo, certificate chain, timestamp and revocation evidence
// cannot push an already-accepted input over the parser limit after signing.
const cosignObjectHeadroom = 2000

// preparedCosignCAdES holds a pre-validated existing CAdES envelope and its
// locally hashed eContent so every local-side check runs before Aruba signs.
type preparedCosignCAdES struct {
	existing cmsSigned
	certs    []*x509.Certificate
	content  []byte
	digest   [sha256.Size]byte
}

// prepareCosignCAdES parses, validates and dry-runs all local transformations
// on an existing attached CAdES envelope before credentials, OTP or remote
// signing are touched.
func prepareCosignCAdES(ctx context.Context, data []byte) (preparedCosignCAdES, error) {
	var prep preparedCosignCAdES
	existing, e := parseCMS(data)
	if e != nil {
		return prep, e
	}
	if !existing.Content.Type.Equal(pkcs7.OIDData) {
		return prep, fail(8, "content_type", "tipo di contenuto CMS non supportato come documento")
	}
	if len(existing.Signers) >= 64 {
		return prep, fail(5, "depth", "limite firme CMS superato")
	}
	if count, e := berObjectCount(data); e != nil {
		return prep, e
	} else if count > maxBERObjects-cosignObjectHeadroom {
		return prep, fail(5, "ber", "busta CAdES troppo vicina al limite di oggetti ASN.1 per aggiungere una firma")
	}
	p, e := cryptoCMS(data)
	if e != nil {
		return prep, fail(5, "cms", "certificati CMS non leggibili")
	}
	if hasIssuerSerialCollision(p.Certificates) {
		return prep, fail(5, "certificate", "busta CAdES con certificati distinti con stesso issuer e seriale")
	}
	var existingSignerDigests []pkix.AlgorithmIdentifier
	for _, si := range existing.Signers {
		if si.Version != 1 {
			return prep, fail(8, "cms_version", "versione SignerInfo non supportata")
		}
		if hasLTA, e := hasArchiveTimestamp(si.Unsigned, 0); e != nil {
			return prep, e
		} else if hasLTA {
			return prep, fail(8, "cades_lta", "cosign su busta CAdES con archive timestamp o attributi LTA non supportato")
		}
		existingSignerDigests = append(existingSignerDigests, si.Digest)
	}
	content, e := contentBytes(existing)
	if e != nil {
		return prep, e
	}
	// Dry-run every local set/DER transformation on the existing side so a
	// malformed existing container can never fail after Aruba has signed.
	if existing.Digests, e = mergeAlgorithmIdentifiers(existing.Digests, existingSignerDigests); e != nil {
		return prep, e
	}
	if existing.Certificates, e = canonicalTaggedSet(0, existing.Certificates.Bytes); e != nil {
		return prep, e
	}
	if existing.CRLs, e = canonicalTaggedSet(1, existing.CRLs.Bytes); e != nil {
		return prep, e
	}
	if existing.Signers, e = canonicalizeSignersUnsigned(existing.Signers); e != nil {
		return prep, e
	}
	if existing.Version, e = cmsSignedDataVersion(existing); e != nil {
		return prep, e
	}
	reencoded, e := encodeCMS(existing)
	if e != nil {
		return prep, fail(5, "cms", "busta CAdES esistente non ricodificabile in DER")
	}
	if count, e := berObjectCount(reencoded); e != nil || count > maxBERObjects-cosignObjectHeadroom {
		return prep, fail(5, "ber", "busta CAdES oltre il limite di oggetti ASN.1")
	}
	// Verify the canonicalized existing envelope before signing so any
	// local verification incompatibility is caught prior to calling Aruba.
	opts := VerifyOptions{Policy: "integrity", Offline: true}
	before, e := Verify(ctx, data, opts)
	if e != nil || !verifySucceeded(before) {
		return prep, fail(5, "preflight", "input firmato non valido")
	}
	after, e := Verify(ctx, reencoded, opts)
	if e != nil || !verifySucceeded(after) || len(after.Signatures) != len(before.Signatures) || !preservesSignatures(before.Signatures, after.Signatures) {
		return prep, fail(5, "preflight", "busta CAdES esistente non ricodificabile senza alterare le firme")
	}
	prep.existing = existing
	prep.certs = p.Certificates
	prep.content = content
	prep.digest = sha256.Sum256(content)
	return prep, nil
}

// checkCosignSignerCollision rejects an existing envelope that already carries
// a different certificate with the same issuer and serial as the signing cert.
func checkCosignSignerCollision(certs []*x509.Certificate, signer *x509.Certificate) error {
	if signer == nil {
		return nil
	}
	for _, c := range certs {
		if c.SerialNumber.Cmp(signer.SerialNumber) == 0 && bytes.Equal(c.RawIssuer, signer.RawIssuer) && !bytes.Equal(c.Raw, signer.Raw) {
			return fail(5, "certificate", "busta CAdES contiene un certificato diverso con stesso issuer e seriale del firmatario")
		}
	}
	return nil
}

func hasArchiveTimestamp(attrs []cmsAttribute, depth int) (bool, error) {
	if depth > 8 {
		return false, fail(5, "depth", "troppe controfirme annidate")
	}
	for _, a := range attrs {
		if a.Type.Equal(oidArchiveTimestampV1) || a.Type.Equal(oidArchiveTimestampV2) || a.Type.Equal(oidArchiveTimestampV3) || a.Type.Equal(oidCAdESLTV) {
			return true, nil
		}
		if a.Type.Equal(oidCounter) {
			var children []cmsSigner
			wire, e := asn1.Marshal(a.Value)
			if e != nil {
				return false, fail(5, "counter", "attributo controfirma non valido")
			}
			if rest, e := asn1.UnmarshalWithParams(wire, &children, "set"); e != nil || len(rest) != 0 {
				return false, fail(5, "counter", "controfirme non valide")
			}
			for _, child := range children {
				found, e := hasArchiveTimestamp(child.Unsigned, depth+1)
				if e != nil || found {
					return found, e
				}
			}
		}
	}
	return false, nil
}

// localCAdES computes the document SHA-256 digest locally, asks Aruba to sign
// only that 32-byte digest with pkcs7signhash (keeping signing-time for
// CAdES-B-B / B-T), and assembles the attached .p7m envelope in DER locally.
// Once SignPKCS7Hash has succeeded, any assembly failure returns the raw CMS
// alongside issuedNotSaved so the caller never treats an already-issued
// signature as an ordinary retryable failure and --keep-unverified keeps it.
func localCAdES(ctx context.Context, client *SOAPClient, data []byte, creds Credentials, cert Certificate, otp, session string, cosign bool) ([]byte, error) {
	var prep preparedCosignCAdES
	var digest [sha256.Size]byte
	if cosign {
		var e error
		prep, e = prepareCosignCAdES(ctx, data)
		if e != nil {
			return nil, e
		}
		if e = checkCosignSignerCollision(prep.certs, cert.Cert); e != nil {
			return nil, e
		}
		digest = prep.digest
	} else {
		digest = sha256.Sum256(data)
	}
	cms, e := client.SignPKCS7Hash(ctx, digest[:], creds, cert.ID, otp, session, false)
	if e != nil {
		return nil, e
	}
	var out []byte
	if cosign {
		out, e = finishCosignCAdES(prep, cms)
	} else {
		out, e = attachCAdES(cms, data)
	}
	if e != nil {
		return cms, issuedNotSaved("firma emessa ma busta CAdES non assemblata", e)
	}
	return out, nil
}

// validateCMSSigningTime checks RFC 5652 §11.3: exactly one Time value in
// strict DER UTC form — YYMMDDHHMMSSZ (UTCTime) for 1950–2049, and
// YYYYMMDDHHMMSSZ (GeneralizedTime, no fractional seconds) for 2050+.
func validateCMSSigningTime(setBody []byte) error {
	var raw asn1.RawValue
	if rest, e := asn1.Unmarshal(setBody, &raw); e != nil || len(rest) != 0 || raw.Class != asn1.ClassUniversal || raw.IsCompound {
		return fail(5, "signed_attributes", "attributo signingTime non valido nella firma CAdES restituita")
	}
	s := string(raw.Bytes)
	allDigits := func(v string) bool {
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return false
			}
		}
		return true
	}
	switch raw.Tag {
	case asn1.TagUTCTime:
		if len(s) != 13 || s[12] != 'Z' || !allDigits(s[:12]) {
			return fail(5, "signed_attributes", "signingTime UTCTime deve avere forma YYMMDDHHMMSSZ (RFC 5652)")
		}
		at, e := time.Parse("060102150405Z", s)
		if e != nil {
			return fail(5, "signed_attributes", "attributo signingTime non valido nella firma CAdES restituita")
		}
		// RFC 5652 §11.3 maps 50–99 to 1950–1999 and 00–49 to 2000–2049.
		yy := (int(s[0]-'0') * 10) + int(s[1]-'0')
		year := 2000 + yy
		if yy >= 50 {
			year = 1900 + yy
		}
		if at.Year()%100 != yy || year < 1950 || year > 2049 {
			return fail(5, "signed_attributes", "anno signingTime fuori intervallo UTCTime")
		}
		return nil
	case asn1.TagGeneralizedTime:
		if len(s) != 15 || s[14] != 'Z' || !allDigits(s[:14]) {
			return fail(5, "signed_attributes", "signingTime GeneralizedTime deve avere forma YYYYMMDDHHMMSSZ (RFC 5652)")
		}
		at, e := time.Parse("20060102150405Z", s)
		if e != nil {
			return fail(5, "signed_attributes", "attributo signingTime non valido nella firma CAdES restituita")
		}
		if at.Year() < 2050 {
			return fail(5, "signed_attributes", "signingTime tra 1950 e 2049 deve essere codificato come UTCTime (RFC 5652)")
		}
		return nil
	default:
		return fail(5, "signed_attributes", "attributo signingTime non valido nella firma CAdES restituita")
	}
}

// parseDetachedCAdES parses and validates the detached CMS SignedData returned
// by Aruba's pkcs7signhash for digest: canonical wire signed attributes, a
// single detached id-data v1 signer using SHA-256, and exactly one valid
// contentType, messageDigest, signingCertificateV2 and signingTime attribute
// (ETSI EN 319 122-1 CAdES-B-B / B-T).
func parseDetachedCAdES(cms, digest []byte) (cmsSigned, error) {
	sd, e := parseCMS(cms)
	if e != nil {
		head := cms[:min(4, len(cms))]
		return cmsSigned{}, fail(5, "cms", fmt.Sprintf("firma restituita non è un CMS valido (%d byte, inizio %x)", len(cms), head))
	}
	if len(sd.Signers) != 1 || len(sd.Content.Content.Bytes) != 0 {
		return cmsSigned{}, fail(5, "cms", "serve un CMS detached con un solo firmatario")
	}
	if !sd.Content.Type.Equal(pkcs7.OIDData) {
		return cmsSigned{}, fail(5, "content_type", "tipo di contenuto CMS non supportato")
	}
	si := sd.Signers[0]
	if si.Version != 1 {
		return cmsSigned{}, fail(5, "cms_version", "versione SignerInfo restituita non supportata")
	}
	if !si.Digest.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA256) {
		return cmsSigned{}, fail(5, "algorithm", "algoritmo digest della firma CAdES diverso da SHA-256")
	}
	seen := map[string]bool{}
	var ctCount, mdCount, certV2Count, stCount int
	for _, a := range si.Signed {
		key := a.Type.String()
		if seen[key] {
			return cmsSigned{}, fail(5, "signed_attributes", "attributi firmati duplicati nella firma restituita")
		}
		seen[key] = true
		switch {
		case a.Type.Equal(pkcs7.OIDAttributeMessageDigest):
			var md []byte
			if rest, e := asn1.Unmarshal(a.Value.Bytes, &md); e != nil || len(rest) != 0 || !bytes.Equal(md, digest) {
				return cmsSigned{}, fail(5, "cms", "la firma restituita non copre l'impronta inviata")
			}
			mdCount++
		case a.Type.Equal(pkcs7.OIDAttributeContentType):
			var oid asn1.ObjectIdentifier
			if rest, e := asn1.Unmarshal(a.Value.Bytes, &oid); e != nil || len(rest) != 0 || !oid.Equal(pkcs7.OIDData) {
				return cmsSigned{}, fail(5, "signed_attributes", "attributo contentType mancante o non valido nella firma restituita")
			}
			ctCount++
		case a.Type.Equal(oidSigningCertV2):
			var binding signingCertV2
			if rest, e := asn1.Unmarshal(a.Value.Bytes, &binding); e != nil || len(rest) != 0 || len(binding.Certs) == 0 {
				return cmsSigned{}, fail(5, "binding", "attributo signingCertificateV2 non valido nella firma restituita")
			}
			for _, ref := range binding.Certs {
				if e := validateESSIssuerSerial(ref.Issuer, nil); e != nil {
					return cmsSigned{}, e
				}
			}
			certV2Count++
		case a.Type.Equal(pkcs7.OIDAttributeSigningTime):
			if e := validateCMSSigningTime(a.Value.Bytes); e != nil {
				return cmsSigned{}, e
			}
			stCount++
		}
	}
	if mdCount != 1 {
		return cmsSigned{}, fail(5, "cms", "la firma restituita non copre l'impronta inviata")
	}
	if ctCount != 1 {
		return cmsSigned{}, fail(5, "signed_attributes", "attributo contentType mancante o non valido nella firma restituita")
	}
	if certV2Count != 1 {
		return cmsSigned{}, fail(5, "binding", "attributo signingCertificateV2 mancante nella firma CAdES restituita")
	}
	if stCount != 1 {
		return cmsSigned{}, fail(5, "signed_attributes", "attributo signingTime mancante nella firma CAdES restituita")
	}
	return sd, nil
}

// attachCAdES embeds the original document bytes into a detached CMS SignedData
// returned by pkcs7signhash, producing a DER-encoded attached CAdES envelope.
func attachCAdES(cms, data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	sd, e := parseDetachedCAdES(cms, digest[:])
	if e != nil {
		return nil, e
	}
	if sd.Digests, e = mergeAlgorithmIdentifiers(sd.Digests, []pkix.AlgorithmIdentifier{sd.Signers[0].Digest}); e != nil {
		return nil, e
	}
	if sd.Certificates, e = canonicalTaggedSet(0, sd.Certificates.Bytes); e != nil {
		return nil, e
	}
	if sd.CRLs, e = canonicalTaggedSet(1, sd.CRLs.Bytes); e != nil {
		return nil, e
	}
	if sd.Signers, e = canonicalizeSignersUnsigned(sd.Signers); e != nil {
		return nil, e
	}
	octets, e := asn1.Marshal(data)
	if e != nil {
		return nil, e
	}
	sd.Content = cmsContent{
		Type:    pkcs7.OIDData,
		Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: octets},
	}
	if sd.Version, e = cmsSignedDataVersion(sd); e != nil {
		return nil, e
	}
	return encodeCMS(sd)
}

// mergeCAdES parses an existing attached CAdES envelope and adds the SignerInfo
// (with its digest algorithm, certificates and revocation info) from a detached
// CMS SignedData. Earlier signatures, countersignatures, timestamps and their
// IDs are semantically preserved while sets are emitted in canonical DER.
func mergeCAdES(existingData, cms []byte) ([]byte, error) {
	prep, e := prepareCosignCAdES(context.Background(), existingData)
	if e != nil {
		return nil, e
	}
	return finishCosignCAdES(prep, cms)
}

func finishCosignCAdES(prep preparedCosignCAdES, cms []byte) ([]byte, error) {
	added, e := parseDetachedCAdES(cms, prep.digest[:])
	if e != nil {
		return nil, e
	}
	addedSigners, e := canonicalizeSignersUnsigned(added.Signers)
	if e != nil {
		return nil, e
	}
	existing := prep.existing
	if existing.Digests, e = mergeAlgorithmIdentifiers(existing.Digests, added.Digests, []pkix.AlgorithmIdentifier{addedSigners[0].Digest}); e != nil {
		return nil, e
	}
	if existing.Certificates, e = canonicalTaggedSet(0, existing.Certificates.Bytes, added.Certificates.Bytes); e != nil {
		return nil, e
	}
	if existing.CRLs, e = canonicalTaggedSet(1, existing.CRLs.Bytes, added.CRLs.Bytes); e != nil {
		return nil, e
	}
	existing.Signers = append(append([]cmsSigner(nil), existing.Signers...), addedSigners[0])
	if existing.Version, e = cmsSignedDataVersion(existing); e != nil {
		return nil, e
	}
	return encodeCMS(existing)
}

// cmsSignedDataVersion computes SignedData.version from the actual fields
// present, per RFC 5652 §5.1.
func cmsSignedDataVersion(sd cmsSigned) (int, error) {
	for _, si := range sd.Signers {
		if si.Version != 1 {
			return 0, fail(8, "cms_version", "versione SignerInfo non supportata")
		}
	}
	version := 1
	if !sd.Content.Type.Equal(pkcs7.OIDData) {
		version = 3
	}
	for rest := sd.Certificates.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var e error
		rest, e = asn1.Unmarshal(rest, &raw)
		if e != nil {
			return 0, fail(5, "cms", "certificati CMS non validi")
		}
		if raw.Class == asn1.ClassContextSpecific {
			switch raw.Tag {
			case 1:
				version = max(version, 3)
			case 2:
				version = max(version, 4)
			case 3:
				version = 5
			}
		}
	}
	for rest := sd.CRLs.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var e error
		rest, e = asn1.Unmarshal(rest, &raw)
		if e != nil {
			return 0, fail(5, "cms", "revoche CMS non valide")
		}
		if raw.Class == asn1.ClassContextSpecific && raw.Tag == 1 {
			version = 5
		}
	}
	return version, nil
}

// canonicalizeSignersUnsigned sorts every signer's UnsignedAttributes SET and
// multi-value attribute SETs into DER order (RFC 5652 §5.3, X.690 §11.6)
// without ever touching SignedAttributes or Signature bytes.
func canonicalizeSignersUnsigned(signers []cmsSigner) ([]cmsSigner, error) {
	out := make([]cmsSigner, len(signers))
	for i, si := range signers {
		var e error
		si.Unsigned, e = canonicalUnsignedAttrs(si.Unsigned, 0)
		if e != nil {
			return nil, e
		}
		out[i] = si
	}
	return out, nil
}

func canonicalUnsignedAttrs(attrs []cmsAttribute, depth int) ([]cmsAttribute, error) {
	if len(attrs) == 0 {
		return nil, nil
	}
	if depth > 8 {
		return nil, fail(5, "depth", "troppe controfirme annidate")
	}
	out := make([]cmsAttribute, len(attrs))
	for i, a := range attrs {
		if a.Type.Equal(oidCounter) {
			var children []cmsSigner
			wire, e := asn1.Marshal(a.Value)
			if e != nil {
				return nil, fail(5, "counter", "attributo controfirma non valido")
			}
			if rest, e := asn1.UnmarshalWithParams(wire, &children, "set"); e != nil || len(rest) != 0 {
				return nil, fail(5, "counter", "controfirme non valide")
			}
			encoded := make([][]byte, len(children))
			for j, child := range children {
				child.Unsigned, e = canonicalUnsignedAttrs(child.Unsigned, depth+1)
				if e != nil {
					return nil, e
				}
				if encoded[j], e = asn1.Marshal(child); e != nil {
					return nil, e
				}
			}
			sort.Slice(encoded, func(x, y int) bool { return bytes.Compare(encoded[x], encoded[y]) < 0 })
			var joined []byte
			for _, item := range encoded {
				joined = append(joined, item...)
			}
			a = rawAttr(a.Type, joined)
		} else {
			sorted, e := sortASN1SetElements(a.Value.Bytes)
			if e != nil {
				return nil, e
			}
			a = rawAttr(a.Type, sorted)
		}
		out[i] = a
	}
	encoded := make([][]byte, len(out))
	for i, a := range out {
		var e error
		if encoded[i], e = asn1.Marshal(a); e != nil {
			return nil, e
		}
	}
	order := make([]int, len(out))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return bytes.Compare(encoded[order[i]], encoded[order[j]]) < 0 })
	sorted := make([]cmsAttribute, len(out))
	for i, idx := range order {
		sorted[i] = out[idx]
	}
	return sorted, nil
}

func sortASN1SetElements(body []byte) ([]byte, error) {
	var items [][]byte
	for rest := body; len(rest) > 0; {
		var raw asn1.RawValue
		var e error
		rest, e = asn1.Unmarshal(rest, &raw)
		if e != nil {
			return nil, fail(5, "cms", "struttura SET ASN.1 non valida")
		}
		items = append(items, bytes.Clone(raw.FullBytes))
	}
	sort.Slice(items, func(i, j int) bool { return bytes.Compare(items[i], items[j]) < 0 })
	var out []byte
	for _, item := range items {
		out = append(out, item...)
	}
	return out, nil
}

func canonicalTaggedSet(tag int, parts ...[]byte) (asn1.RawValue, error) {
	merged, e := mergeASN1Set(parts...)
	if e != nil || len(merged) == 0 {
		return asn1.RawValue{}, e
	}
	return asn1.RawValue{Class: 2, Tag: tag, IsCompound: true, Bytes: merged}, nil
}

// mergeASN1Set combines DER elements from SET OF bodies, removing exact
// duplicates and sorting lexicographically per DER (X.690 §11.6).
func mergeASN1Set(parts ...[]byte) ([]byte, error) {
	seen := map[string]bool{}
	var items [][]byte
	for _, part := range parts {
		rest := part
		for len(rest) > 0 {
			var raw asn1.RawValue
			var e error
			rest, e = asn1.Unmarshal(rest, &raw)
			if e != nil {
				return nil, fail(5, "cms", "struttura SET ASN.1 non valida")
			}
			key := string(raw.FullBytes)
			if !seen[key] {
				seen[key] = true
				items = append(items, bytes.Clone(raw.FullBytes))
			}
		}
	}
	sort.Slice(items, func(i, j int) bool { return bytes.Compare(items[i], items[j]) < 0 })
	var out []byte
	for _, item := range items {
		out = append(out, item...)
	}
	return out, nil
}

// mergeAlgorithmIdentifiers deduplicates DigestAlgorithmIdentifiers so
// SignedData.digestAlgorithms lists each algorithm used by any signer once.
func mergeAlgorithmIdentifiers(groups ...[]pkix.AlgorithmIdentifier) ([]pkix.AlgorithmIdentifier, error) {
	seen := map[string]bool{}
	var out []pkix.AlgorithmIdentifier
	for _, g := range groups {
		for _, alg := range g {
			if len(alg.Algorithm) == 0 {
				continue
			}
			key, e := algIDKey(alg)
			if e != nil {
				return nil, e
			}
			if !seen[key] {
				seen[key] = true
				out = append(out, alg)
			}
		}
	}
	return out, nil
}

func algIDKey(alg pkix.AlgorithmIdentifier) (string, error) {
	if len(alg.Parameters.FullBytes) == 0 || bytes.Equal(alg.Parameters.FullBytes, asn1.NullBytes) {
		return alg.Algorithm.String(), nil
	}
	der, e := asn1.Marshal(alg)
	if e != nil {
		return "", e
	}
	return string(der), nil
}
