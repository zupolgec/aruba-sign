package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/ocsp"
)

// fetchFunc retrieves public validation data (issuer certificates, OCSP,
// CRL); tests replace it so they never reach the network.
type fetchFunc func(ctx context.Context, address, method string, body []byte, contentType string) ([]byte, error)

func publicFetch(ctx context.Context, address, method string, body []byte, contentType string) ([]byte, error) {
	return publicRequest(ctx, address, method, body, contentType, "", "", "")
}

// maxCRL bounds a downloaded revocation list.
const maxCRL = 5_000_000

// addDSS appends PAdES-LT validation data for the signature just made: the
// certificate chains of signer and timestamp authority, with an OCSP response
// (or a CRL) for each certificate. The signature exists already, so this is
// best effort: whatever cannot be gathered is reported, and without any
// revocation data the signed file is returned unchanged.
func addDSS(ctx context.Context, signed, cms []byte, fetch fetchFunc) ([]byte, []string) {
	var notes []string
	p, e := cryptoCMS(cms)
	if e != nil || len(p.Signers) != 1 {
		return signed, []string{"dati di validazione non aggiunti: firma non analizzabile"}
	}
	pool := append([]*x509.Certificate{}, p.Certificates...)
	leaf := p.GetOnlySigner()
	var tsaLeaf *x509.Certificate
	for _, a := range p.Signers[0].UnauthenticatedAttributes {
		if a.Type.Equal(oidTimestamp) {
			if ts, e := parseTimestampToken(a.Value.Bytes); e == nil && len(ts.Certificates) > 0 {
				pool = append(pool, ts.Certificates...)
				tsaLeaf = tsaCertificate(ts.Certificates)
			} else {
				notes = append(notes, "marca della firma non leggibile: certificati della TSA non aggiunti ai dati di validazione")
			}
		}
	}
	if leaf == nil {
		return signed, []string{"dati di validazione non aggiunti: certificato del firmatario assente"}
	}
	var certs, ocsps, crls [][]byte
	seen := map[string]bool{}
	addCert := func(c *x509.Certificate) {
		if !seen[string(c.Raw)] {
			seen[string(c.Raw)] = true
			certs = append(certs, c.Raw)
		}
	}
	signerRevocation := false
	for _, start := range []struct {
		cert  *x509.Certificate
		label string
	}{{leaf, "firmatario"}, {tsaLeaf, "marca temporale"}} {
		if start.cert == nil {
			continue
		}
		chain := issuerChain(ctx, start.cert, &pool, fetch)
		for i, c := range chain {
			addCert(c)
			if i+1 >= len(chain) {
				if !selfSigned(c) {
					notes = append(notes, "dati di validazione incompleti ("+start.label+"): certificato emittente non reperibile")
				}
				break
			}
			if resp := fetchOCSP(ctx, c, chain[i+1], fetch); resp != nil {
				ocsps = append(ocsps, resp)
			} else if crl := fetchCRL(ctx, c, chain[i+1], fetch); crl != nil {
				crls = append(crls, crl)
			} else {
				notes = append(notes, "dati di validazione incompleti ("+start.label+"): stato di revoca non disponibile")
				continue
			}
			if c == leaf {
				signerRevocation = true
			}
		}
	}
	if !signerRevocation {
		return signed, append(notes, "dati di validazione non aggiunti: firma con marca senza stato di revoca del firmatario (PAdES-B-T)")
	}
	out, e := writeDSS(signed, certs, ocsps, crls)
	if e != nil {
		return signed, append(notes, "dati di validazione non aggiunti: "+e.Error())
	}
	return out, notes
}

func tsaCertificate(certs []*x509.Certificate) *x509.Certificate {
	for _, c := range certs {
		for _, u := range c.ExtKeyUsage {
			if u == x509.ExtKeyUsageTimeStamping {
				return c
			}
		}
	}
	return nil
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

// issuerChain follows issuers from c through the known certificates, then
// through the issuer URL (AIA) of each certificate, up to a root.
func issuerChain(ctx context.Context, c *x509.Certificate, pool *[]*x509.Certificate, fetch fetchFunc) []*x509.Certificate {
	chain := []*x509.Certificate{c}
	for len(chain) < 6 && !selfSigned(c) {
		var issuer *x509.Certificate
		for _, k := range *pool {
			if bytes.Equal(k.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(k) == nil {
				issuer = k
				break
			}
		}
		for _, u := range c.IssuingCertificateURL {
			if issuer != nil {
				break
			}
			b, e := fetch(ctx, u, "GET", nil, "")
			if e != nil {
				continue
			}
			found, e := x509.ParseCertificates(b)
			if e != nil {
				if p, pe := pkcs7.Parse(b); pe == nil {
					found = p.Certificates
				}
			}
			for _, k := range found {
				if bytes.Equal(k.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(k) == nil {
					issuer = k
					*pool = append(*pool, k)
					break
				}
			}
		}
		if issuer == nil {
			break
		}
		chain = append(chain, issuer)
		c = issuer
	}
	return chain
}

func fetchOCSP(ctx context.Context, c, issuer *x509.Certificate, fetch fetchFunc) []byte {
	now := time.Now()
	for _, u := range c.OCSPServer {
		req, e := ocsp.CreateRequest(c, issuer, nil)
		if e != nil {
			continue
		}
		b, e := fetch(ctx, u, "POST", req, "application/ocsp-request")
		if e != nil {
			continue
		}
		if resp, e := verifiedOCSP(b, c, issuer, now); e == nil && resp.Status == ocsp.Good {
			return b
		}
	}
	return nil
}

func fetchCRL(ctx context.Context, c, issuer *x509.Certificate, fetch fetchFunc) []byte {
	now := time.Now()
	for _, u := range c.CRLDistributionPoints {
		b, e := fetch(ctx, u, "GET", nil, "")
		if e != nil || len(b) > maxCRL {
			continue
		}
		crl, e := x509.ParseRevocationList(b)
		if e != nil || crl.CheckSignatureFrom(issuer) != nil || crl.NextUpdate.Before(now) {
			continue
		}
		for _, v := range crl.RevokedCertificateEntries {
			if v.SerialNumber.Cmp(c.SerialNumber) == 0 {
				return nil
			}
		}
		return b
	}
	return nil
}

// writeDSS appends a revision that only adds (or extends) the catalog /DSS.
func writeDSS(signed []byte, certs, ocsps, crls [][]byte) (out []byte, err error) {
	defer func() {
		if recover() != nil {
			err = fail(2, "pdf", "struttura PDF non gestibile")
		}
	}()
	r, e := pdf.NewReader(bytes.NewReader(signed), int64(len(signed)))
	if e != nil {
		return nil, e
	}
	trailer := r.Trailer()
	root := trailer.Key("Root")
	prev, xrefStream, e := lastXref(signed)
	if e != nil {
		return nil, e
	}
	w := &pdfUpdate{next: uint32(max(trailer.Key("Size").Int64(), highestObject(signed)+1)), offsets: map[uint32]int{}, gens: map[uint32]uint16{}}
	w.buf.Write(signed)
	existing := root.Key("DSS")
	refs := func(key string, items [][]byte) string {
		var b bytes.Buffer
		b.WriteString("[")
		if arr := existing.Key(key); arr.Kind() == pdf.Array {
			for i := 0; i < arr.Len(); i++ {
				writeIndex(&b, arr, i, 0)
				b.WriteString(" ")
			}
		}
		for _, item := range items {
			id := w.alloc()
			w.stream(id, "/Filter /FlateDecode", deflate(item))
			fmt.Fprintf(&b, "%d 0 R ", id)
		}
		return strings.TrimSpace(b.String()) + "]"
	}
	overrides := map[string]string{"Certs": refs("Certs", certs), "OCSPs": refs("OCSPs", ocsps), "CRLs": refs("CRLs", crls)}
	dssID := w.alloc()
	if existing.Kind() == pdf.Dict {
		w.object(dssID, 0, serializeDict(existing, overrides))
	} else {
		w.object(dssID, 0, []byte(fmt.Sprintf("<< /Certs %s /OCSPs %s /CRLs %s >>", overrides["Certs"], overrides["OCSPs"], overrides["CRLs"])))
	}
	rootID, rootGen := objID(root)
	w.object(rootID, rootGen, serializeDict(root, map[string]string{"DSS": fmt.Sprintf("%d 0 R", dssID)}))
	if e := w.finish(trailer, prev, xrefStream); e != nil {
		return nil, e
	}
	return w.buf.Bytes(), nil
}
