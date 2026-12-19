package app

import (
	"crypto"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/digitorus/pkcs7"
)

var oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
var oidMGF1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}

const warningDigestInfoWithoutNull = "firma RSA con DigestInfo senza parametri NULL: forma non conforme a RFC 8017, accettata per compatibilità"

// verifySignerCompat verifies a signer the CMS library rejects, with the same
// checks the library applies (messageDigest over content, signing time
// within the certificate validity, signature over the DER signed
// attributes), for two forms only:
//   - RSASSA-PSS (RFC 4056), used by some TSAs;
//   - RSA PKCS#1 v1.5 whose DigestInfo omits the NULL parameters, written by
//     some Italian signing services. RFC 8017 requires NULL there; the
//     signature is accepted with a warning, comparing the whole encoded
//     block, so nothing else of the padding is tolerated.
//
// It returns whether the signature is valid, and a warning when it is valid
// only in the non-conforming form.
func verifySignerCompat(si cmsSigner, cert *x509.Certificate, content []byte) (bool, string) {
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || len(si.Signed) == 0 {
		return false, ""
	}
	h, e := hashAlgorithm(si.Digest.Algorithm)
	if e != nil || !h.Available() {
		return false, ""
	}
	var digest []byte
	found := 0
	for _, a := range si.Signed {
		switch {
		case a.Type.Equal(pkcs7.OIDAttributeMessageDigest):
			found++
			if rest, e := asn1.Unmarshal(a.Value.Bytes, &digest); e != nil || len(rest) != 0 {
				return false, ""
			}
		case a.Type.Equal(pkcs7.OIDAttributeSigningTime):
			var at time.Time
			if _, e := asn1.Unmarshal(a.Value.Bytes, &at); e == nil && (at.After(cert.NotAfter) || at.Before(cert.NotBefore)) {
				return false, ""
			}
		}
	}
	d := h.New()
	d.Write(content)
	if found != 1 || subtle.ConstantTimeCompare(digest, d.Sum(nil)) != 1 {
		return false, ""
	}
	s := h.New()
	s.Write(mustASNSet(si.Signed))
	sum := s.Sum(nil)
	if si.Algorithm.Algorithm.Equal(oidRSAPSS) {
		salt, ok := pssParameters(si.Algorithm.Parameters, h)
		if !ok {
			return false, ""
		}
		return rsa.VerifyPSS(key, h, sum, si.Signature, &rsa.PSSOptions{SaltLength: salt, Hash: h}) == nil, ""
	}
	if !rsaPKCS1Algorithm(si.Algorithm.Algorithm) {
		return false, ""
	}
	if pkcs1WithoutNull(key, h, si.Digest.Algorithm, sum, si.Signature) {
		return true, warningDigestInfoWithoutNull
	}
	return false, ""
}

func rsaPKCS1Algorithm(oid asn1.ObjectIdentifier) bool {
	for _, v := range []asn1.ObjectIdentifier{pkcs7.OIDEncryptionAlgorithmRSA, pkcs7.OIDEncryptionAlgorithmRSASHA1, pkcs7.OIDEncryptionAlgorithmRSASHA256, pkcs7.OIDEncryptionAlgorithmRSASHA384, pkcs7.OIDEncryptionAlgorithmRSASHA512} {
		if oid.Equal(v) {
			return true
		}
	}
	return false
}

// pssParameters reads RSASSA-PSS-params and accepts them only when the hash
// and the MGF1 hash are the signer's digest algorithm and the trailer is 1.
func pssParameters(raw asn1.RawValue, h crypto.Hash) (int, bool) {
	var p struct {
		Hash    pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
		MGF     pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
		Salt    int                      `asn1:"explicit,optional,default:20,tag:2"`
		Trailer int                      `asn1:"explicit,optional,default:1,tag:3"`
	}
	if rest, e := asn1.Unmarshal(raw.FullBytes, &p); e != nil || len(rest) != 0 {
		return 0, false
	}
	hash := crypto.SHA1 // RFC 4055 defaults
	if len(p.Hash.Algorithm) > 0 {
		var e error
		if hash, e = hashAlgorithm(p.Hash.Algorithm); e != nil {
			return 0, false
		}
	}
	mgfHash := crypto.SHA1
	if len(p.MGF.Algorithm) > 0 {
		var inner pkix.AlgorithmIdentifier
		if !p.MGF.Algorithm.Equal(oidMGF1) {
			return 0, false
		}
		if rest, e := asn1.Unmarshal(p.MGF.Parameters.FullBytes, &inner); e != nil || len(rest) != 0 {
			return 0, false
		}
		var e error
		if mgfHash, e = hashAlgorithm(inner.Algorithm); e != nil {
			return 0, false
		}
	}
	if hash != h || mgfHash != h || p.Trailer != 1 || p.Salt < 0 || p.Salt > 1024 {
		return 0, false
	}
	return p.Salt, true
}

// pkcs1WithoutNull checks an EMSA-PKCS1-v1_5 block built with the DigestInfo
// algorithm identifier without parameters: 00 01 FF..FF 00 DigestInfo.
func pkcs1WithoutNull(key *rsa.PublicKey, h crypto.Hash, oid asn1.ObjectIdentifier, sum, sig []byte) bool {
	k := key.Size()
	if len(sig) != k || key.E < 3 {
		return false
	}
	type algorithmWithoutParameters struct{ Algorithm asn1.ObjectIdentifier }
	info, e := asn1.Marshal(struct {
		Algorithm algorithmWithoutParameters
		Digest    []byte
	}{algorithmWithoutParameters{oid}, sum})
	if e != nil || len(info)+11 > k || len(sum) != h.Size() {
		return false
	}
	s := new(big.Int).SetBytes(sig)
	if s.Cmp(key.N) >= 0 {
		return false
	}
	em := new(big.Int).Exp(s, big.NewInt(int64(key.E)), key.N).FillBytes(make([]byte, k))
	want := make([]byte, k)
	want[1] = 1
	for i := 2; i < k-len(info)-1; i++ {
		want[i] = 0xff
	}
	copy(want[k-len(info):], info)
	return subtle.ConstantTimeCompare(em, want) == 1
}

// signerWarnings reports certificate defects accepted for verification.
func signerWarnings(cert *x509.Certificate) []string {
	if cert.SerialNumber.Sign() <= 0 {
		return []string{"seriale del certificato negativo o nullo: non conforme a RFC 5280"}
	}
	return nil
}
