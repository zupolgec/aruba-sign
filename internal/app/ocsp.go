package app

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"
)

// These structures read only the CertID metadata that x/crypto does not bind
// to the supplied issuer. Signature verification remains in x/crypto/x509.
type ocspCertID struct {
	Algorithm         pkix.AlgorithmIdentifier
	NameHash, KeyHash []byte
	Serial            *big.Int
}

func ocspIDs(wire []byte) ([]ocspCertID, error) {
	var outer struct {
		Status   asn1.Enumerated
		Response struct {
			Type asn1.ObjectIdentifier
			Data []byte
		} `asn1:"explicit,tag:0"`
	}
	if rest, e := asn1.Unmarshal(wire, &outer); e != nil || len(rest) != 0 {
		return nil, fail(5, "ocsp", "risposta OCSP non valida")
	}
	var basic struct {
		Data struct {
			Version    int `asn1:"explicit,optional,tag:0,default:0"`
			Responder  asn1.RawValue
			Produced   time.Time `asn1:"generalized"`
			Responses  []asn1.RawValue
			Extensions []pkix.Extension `asn1:"explicit,optional,tag:1"`
		}
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
		Certs     []asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	if rest, e := asn1.Unmarshal(outer.Response.Data, &basic); e != nil || len(rest) != 0 {
		return nil, fail(5, "ocsp", "risposta OCSP non valida")
	}
	for _, ext := range basic.Data.Extensions {
		if ext.Critical {
			return nil, fail(8, "ocsp", "estensione OCSP critica non supportata")
		}
	}
	var ids []ocspCertID
	for _, single := range basic.Data.Responses {
		var id ocspCertID
		if _, e := asn1.Unmarshal(single.Bytes, &id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, nil
}
func publicKeyBits(c *x509.Certificate) ([]byte, error) {
	var key struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, e := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &key); e != nil || len(rest) != 0 {
		return nil, fail(5, "certificate", "chiave pubblica non valida")
	}
	return key.Key.RightAlign(), nil
}
func verifiedOCSP(wire []byte, c, issuer *x509.Certificate, at time.Time) (*ocsp.Response, error) {
	response, e := ocsp.ParseResponseForCert(wire, c, issuer)
	if e != nil {
		return nil, e
	}
	ids, e := ocspIDs(wire)
	if e != nil {
		return nil, e
	}
	matches := 0
	bits, e := publicKeyBits(issuer)
	if e != nil {
		return nil, e
	}
	for _, id := range ids {
		if id.Serial == nil || id.Serial.Cmp(c.SerialNumber) != 0 {
			continue
		}
		matches++
		h, e := hashAlgorithm(id.Algorithm.Algorithm)
		if e != nil {
			return nil, e
		}
		digest := h.New()
		digest.Write(issuer.RawSubject)
		name := digest.Sum(nil)
		digest.Reset()
		digest.Write(bits)
		if !bytes.Equal(id.NameHash, name) || !bytes.Equal(id.KeyHash, digest.Sum(nil)) {
			return nil, fail(5, "ocsp_issuer", "CertID OCSP non corrisponde all'issuer")
		}
	}
	if matches != 1 {
		return nil, fail(5, "ocsp_issuer", "CertID OCSP assente o ambiguo")
	}
	responder := issuer
	if response.Certificate != nil && !bytes.Equal(response.Certificate.Raw, issuer.Raw) {
		responder = response.Certificate
		authorised := false
		for _, usage := range responder.ExtKeyUsage {
			if usage == x509.ExtKeyUsageOCSPSigning {
				authorised = true
			}
		}
		if !authorised || !bytes.Equal(responder.RawIssuer, issuer.RawSubject) || responder.CheckSignatureFrom(issuer) != nil || responder.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(responder.UnhandledCriticalExtensions) > 0 {
			return nil, fail(5, "ocsp_responder", "responder OCSP non autorizzato")
		}
	}
	if at.Before(responder.NotBefore) || at.After(responder.NotAfter) || response.ProducedAt.Before(responder.NotBefore) || response.ProducedAt.After(responder.NotAfter) {
		return nil, fail(5, "ocsp_responder", "certificato responder OCSP fuori validità")
	}
	responderBits, e := publicKeyBits(responder)
	if e != nil {
		return nil, e
	}
	if len(response.RawResponderName) > 0 && !bytes.Equal(response.RawResponderName, responder.RawSubject) {
		return nil, fail(5, "ocsp_responder", "ResponderID OCSP non corrispondente")
	}
	if len(response.ResponderKeyHash) > 0 {
		h := sha1.Sum(responderBits)
		if !bytes.Equal(h[:], response.ResponderKeyHash) {
			return nil, fail(5, "ocsp_responder", "ResponderID OCSP non corrispondente")
		}
	}
	const skew = 5 * time.Minute
	const maxAge = 7 * 24 * time.Hour
	if response.ThisUpdate.IsZero() || response.ThisUpdate.After(at.Add(skew)) || response.ThisUpdate.Before(at.Add(-maxAge)) || response.NextUpdate.IsZero() || response.NextUpdate.Before(at) || !response.NextUpdate.After(response.ThisUpdate) || response.NextUpdate.Sub(response.ThisUpdate) > maxAge || response.ProducedAt.IsZero() || response.ProducedAt.After(at.Add(skew)) || response.ProducedAt.Before(response.ThisUpdate.Add(-skew)) {
		return nil, fail(5, "ocsp_time", "finestra temporale OCSP non accettabile")
	}
	return response, nil
}
