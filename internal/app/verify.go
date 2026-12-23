package app

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/ocsp"
)

type Check string

const (
	Passed     Check = "passed"
	Failed     Check = "failed"
	Unknown    Check = "unknown"
	NotChecked Check = "not_checked"
	NA         Check = "not_applicable"
)

type SignatureReport struct {
	ID                string            `json:"id"`
	Parent            string            `json:"parent,omitempty"`
	Subject           string            `json:"subject"`
	CertificateSHA256 string            `json:"certificate_sha256"`
	Checks            map[string]Check  `json:"checks"`
	Timestamps        []TimestampReport `json:"timestamps,omitempty"`
	CounterSignatures []SignatureReport `json:"countersignatures,omitempty"`
	RevisionEnd       int64             `json:"revision_end,omitempty"`
	CoversCurrent     bool              `json:"covers_current_revision"`
	CAdES             bool              `json:"cades_attributes"`
	DocMDP            int               `json:"doc_mdp,omitempty"`
	Warnings          []string          `json:"warnings,omitempty"`
}
type TimestampReport struct {
	TokenSHA256 string           `json:"token_sha256"`
	Time        time.Time        `json:"time"`
	Checks      map[string]Check `json:"checks"`
	Subject     string           `json:"subject"`
}
type Verification struct {
	Format     string            `json:"format"`
	Policy     string            `json:"policy"`
	Outcome    string            `json:"outcome"`
	Checks     map[string]Check  `json:"checks"`
	Signatures []SignatureReport `json:"signatures,omitempty"`
	Timestamps []TimestampReport `json:"timestamps,omitempty"`
	Warnings   []string          `json:"warnings,omitempty"`
}
type VerifyOptions struct {
	Policy   string
	Offline  bool
	Roots    *x509.CertPool
	At       time.Time
	Data     []byte
	HasData  bool
	Evidence [][]byte
	fetch    func(context.Context, string, string, []byte, string) ([]byte, error)
}

func LoadRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return x509.NewCertPool(), nil
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, fail(2, "roots", "trust store non leggibile")
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fail(2, "roots", "trust store PEM privo di certificati")
	}
	return p, nil
}
func Verify(ctx context.Context, data []byte, opts VerifyOptions) (Verification, error) {
	if opts.Policy == "" {
		opts.Policy = "trusted"
	}
	if opts.Policy != "integrity" && opts.Policy != "trusted" {
		return Verification{}, fail(8, "policy", "policy non supportata; qualified non implementata")
	}
	if opts.At.IsZero() {
		opts.At = time.Now().UTC()
	}
	r := Verification{Policy: opts.Policy, Outcome: "valid", Checks: map[string]Check{}}
	if bytes.HasPrefix(data, []byte("%PDF-")) {
		if opts.HasData {
			return r, fail(2, "data_option", "--data non applicabile ai PDF")
		}
		return verifyPDF(ctx, data, opts)
	}
	var outer cmsOuter
	if _, e := asn1.Unmarshal(data, &outer); e == nil && outer.Type.Equal(oidTSD) {
		return verifyTSD(ctx, data, opts)
	}
	if t, e := parseTimestampReply(data); e == nil {
		r.Format = "tsr"
		if !opts.HasData {
			r.Outcome = "indeterminate"
			r.Checks["document_binding"] = Unknown
			return r, nil
		}
		t, e = checkToken(t.RawToken, opts.Data)
		if e != nil {
			return r, e
		}
		tr := timestampReport(ctx, t, opts)
		r.Timestamps = []TimestampReport{tr}
		r.Checks["document_binding"] = Passed
		finishVerification(&r)
		return r, nil
	}
	sd, e := parseCMS(data)
	if e != nil {
		return r, e
	}
	p, e := cryptoCMS(data)
	if e != nil {
		return r, fail(5, "cms", "CMS non interpretabile")
	}
	content, e := contentBytes(sd)
	if e != nil {
		if !opts.HasData {
			return r, e
		}
		content = opts.Data
		p.Content = content
	} else if opts.HasData && !bytes.Equal(content, opts.Data) {
		return r, fail(5, "document_binding", "contenuto incorporato diverso dai dati --data")
	}
	if !sd.Content.Type.Equal(pkcs7.OIDData) {
		return r, fail(8, "content_type", "tipo di contenuto CMS non supportato come documento")
	}
	r.Format = "cades"
	opts.Evidence = append(opts.Evidence, embeddedOCSP(sd)...)
	r.Signatures, e = verifySigners(ctx, sd, p, content, opts, "", 0)
	if e != nil {
		return r, e
	}
	r.Checks["content_integrity"] = Passed
	finishVerification(&r)
	return r, nil
}
func verifySigners(ctx context.Context, sd cmsSigned, p *pkcs7.PKCS7, content []byte, opts VerifyOptions, parent string, depth int) ([]SignatureReport, error) {
	if depth > 8 || len(sd.Signers) > 64 {
		return nil, fail(5, "depth", "limite firme/controfirme superato")
	}
	out := make([]SignatureReport, 0, len(sd.Signers))
	for _, si := range sd.Signers {
		cert := signerCert(si, p.Certificates)
		if cert == nil {
			return nil, fail(5, "certificate", "certificato firmatario assente")
		}
		report := SignatureReport{ID: signatureID(si, cert, parent), Parent: parent, Subject: cert.Subject.String(), CertificateSHA256: fingerprint(cert.Raw), Checks: map[string]Check{}, CoversCurrent: true}
		// Verify each SignerInfo in an isolated detached view carrying only
		// the resolved signer certificate so duplicate signatures or colliding
		// issuer+serial certificates can never cross-match another SignerInfo.
		singleSD := sd
		singleSD.Signers = []cmsSigner{si}
		singleSD.Certificates = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: cert.Raw}
		singleSD.CRLs = asn1.RawValue{}
		singleSD.Content.Content = asn1.RawValue{}
		singleDER, e := encodeCMS(singleSD)
		if e != nil {
			return nil, fail(5, "signer", "firmatario CMS non codificabile")
		}
		q, e := pkcs7.Parse(singleDER)
		if e != nil || len(q.Signers) != 1 {
			return nil, fail(5, "signer", "firmatario CMS non interpretabile")
		}
		q.Content = content
		// CurrentTime prevents pkcs7 from using the unauthenticated trust of signingTime.
		report.Checks["signature"] = Passed
		if q.VerifyWithOpts(x509.VerifyOptions{CurrentTime: opts.At}) != nil {
			if ok, warning := verifySignerCompat(si, cert, content); !ok {
				report.Checks["signature"] = Failed
			} else if warning != "" {
				report.Warnings = append(report.Warnings, warning)
			}
		}
		report.Warnings = append(report.Warnings, signerWarnings(cert)...)
		if e := validateBinding(si, cert); e != nil {
			report.Checks["certificate_binding"] = Failed
		} else if !bindingPresent(si) {
			report.Checks["certificate_binding"] = NA
		} else {
			report.Checks["certificate_binding"] = Passed
		}
		seen := map[string]bool{}
		contentTypeFound := false
		for _, a := range si.Signed {
			key := a.Type.String()
			if seen[key] {
				report.Checks["signed_attributes"] = Failed
			}
			seen[key] = true
			if a.Type.Equal(oidSigningCertV2) {
				report.CAdES = true
			}
			if a.Type.Equal(pkcs7.OIDAttributeContentType) {
				contentTypeFound = true
				var oid asn1.ObjectIdentifier
				rest, e := asn1.Unmarshal(a.Value.Bytes, &oid)
				if e != nil || len(rest) != 0 || parent != "" || !oid.Equal(sd.Content.Type) {
					report.Checks["signed_attributes"] = Failed
				}
			}
		}
		if parent == "" && len(si.Signed) > 0 && !contentTypeFound {
			report.Checks["signed_attributes"] = Failed
		}
		if !canonicalAttributes(si.Signed) {
			report.Checks["signed_attributes"] = Failed
		}
		if report.Checks["signed_attributes"] == "" {
			report.Checks["signed_attributes"] = Passed
		}
		if key, ok := cert.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() < 2048 {
			report.Checks["key_strength"] = Failed
		}
		for _, a := range si.Unsigned {
			if a.Type.Equal(oidTimestamp) {
				var token asn1.RawValue
				rest, e := asn1.Unmarshal(a.Value.Bytes, &token)
				if e != nil || len(rest) != 0 {
					report.Checks["timestamp"] = Failed
					continue
				}
				t, e := checkToken(token.FullBytes, si.Signature)
				if e != nil {
					report.Checks["timestamp"] = Failed
					continue
				}
				report.Timestamps = append(report.Timestamps, timestampReport(ctx, t, opts))
			}
			if a.Type.Equal(oidCounter) {
				var children []cmsSigner
				b, _ := asn1.Marshal(a.Value)
				if rest, e := asn1.UnmarshalWithParams(b, &children, "set"); e != nil || len(rest) != 0 || len(children) == 0 {
					return nil, fail(5, "counter", "attributo controfirma non valido")
				}
				childSD := sd
				childSD.Signers = children
				octets, _ := asn1.Marshal(si.Signature)
				childSD.Content = cmsContent{Type: pkcs7.OIDData, Content: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: octets}}
				der, e := encodeCMS(childSD)
				if e != nil {
					return nil, e
				}
				cp, e := cryptoCMS(der)
				if e != nil {
					return nil, fail(5, "counter", "controfirmatario non leggibile")
				}
				counters, e := verifySigners(ctx, childSD, cp, si.Signature, opts, report.ID, depth+1)
				if e != nil {
					return nil, e
				}
				report.CounterSignatures = append(report.CounterSignatures, counters...)
			}
		}
		report.Checks["trust"] = NotChecked
		report.Checks["revocation"] = NotChecked
		if opts.Policy == "trusted" {
			report.Checks["trust"], report.Checks["revocation"] = checkCertificate(ctx, cert, p.Certificates, opts, false)
		}
		out = append(out, report)
	}
	return out, nil
}
func timestampReport(ctx context.Context, t *timestamp.Timestamp, opts VerifyOptions) TimestampReport {
	r := TimestampReport{Time: t.Time, Checks: map[string]Check{"signature": Passed, "imprint": Passed, "trust": NotChecked, "revocation": NotChecked}}
	canonical, _, e := normaliseBER(t.RawToken, 0, 0)
	if e == nil {
		r.TokenSHA256 = fingerprint(canonical)
	}
	p, e := cryptoCMS(t.RawToken)
	if e != nil || p.GetOnlySigner() == nil {
		r.Checks["signature"] = Failed
		return r
	}
	c := p.GetOnlySigner()
	r.Subject = c.Subject.String()
	sd, e := parseCMS(t.RawToken)
	if e != nil || !bindingPresent(sd.Signers[0]) || validateBinding(sd.Signers[0], c) != nil {
		r.Checks["certificate_binding"] = Failed
	} else {
		r.Checks["certificate_binding"] = Passed
	}
	eku := false
	for _, v := range c.ExtKeyUsage {
		if v == x509.ExtKeyUsageTimeStamping {
			eku = true
		}
	}
	critical := false
	for _, ext := range c.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) && ext.Critical {
			critical = true
		}
	}
	if !critical || len(c.ExtKeyUsage) != 1 || len(c.UnknownExtKeyUsage) > 0 {
		eku = false
	}
	if !eku {
		r.Checks["tsa_usage"] = Failed
	} else {
		r.Checks["tsa_usage"] = Passed
	}
	if t.Time.After(opts.At.Add(5 * time.Minute)) {
		r.Checks["time"] = Failed
	}
	if opts.Policy == "trusted" {
		at := opts
		at.At = t.Time
		r.Checks["trust"], r.Checks["revocation"] = checkCertificate(ctx, c, t.Certificates, at, true)
	}
	return r
}
func finishVerification(r *Verification) {
	bad, unknown := false, false
	var checks func(map[string]Check)
	checks = func(m map[string]Check) {
		for _, v := range m {
			if v == Failed {
				bad = true
			}
			if v == Unknown {
				unknown = true
			}
		}
	}
	checks(r.Checks)
	var walk func([]SignatureReport)
	walk = func(ss []SignatureReport) {
		for _, s := range ss {
			checks(s.Checks)
			for _, t := range s.Timestamps {
				checks(t.Checks)
			}
			walk(s.CounterSignatures)
		}
	}
	walk(r.Signatures)
	for _, t := range r.Timestamps {
		checks(t.Checks)
	}
	if bad {
		r.Outcome = "invalid"
	} else if unknown {
		r.Outcome = "indeterminate"
	} else if r.Outcome != "unsigned" {
		r.Outcome = "valid"
	}
}
func checkCertificate(ctx context.Context, c *x509.Certificate, all []*x509.Certificate, opts VerifyOptions, tsa bool) (Check, Check) {
	roots := opts.Roots
	if roots == nil {
		roots = x509.NewCertPool()
	}
	inter := x509.NewCertPool()
	for _, v := range all {
		if !bytes.Equal(c.Raw, v.Raw) {
			inter.AddCert(v)
		}
	}
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	if tsa {
		usage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
	}
	if !tsa && !documentCertificateUsage(c) {
		return Failed, NotChecked
	}
	if c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return Failed, NotChecked
	}
	chains, e := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: usage, CurrentTime: opts.At})
	if e != nil {
		if _, ok := e.(x509.UnknownAuthorityError); ok {
			return Unknown, Unknown
		}
		if invalid, ok := e.(x509.CertificateInvalidError); ok && invalid.Reason == x509.Expired {
			return Unknown, Unknown
		}
		return Failed, Unknown
	}
	if !tsa {
		for _, ca := range chains[0][1:] {
			allowAny := false
			for _, eku := range ca.ExtKeyUsage {
				if eku == x509.ExtKeyUsageAny {
					allowAny = true
				}
			}
			if !allowAny && !documentCertificateUsage(ca) {
				return Failed, NotChecked
			}
		}
	}
	if len(chains[0]) < 2 {
		return Passed, Unknown
	}
	status := Passed
	for i := 0; i < len(chains[0])-1; i++ {
		rev := checkRevocation(ctx, chains[0][i], chains[0][i+1], opts)
		if rev == Failed {
			return Passed, Failed
		}
		if rev == Unknown {
			status = Unknown
		}
	}
	return Passed, status
}
func checkRevocation(ctx context.Context, c, issuer *x509.Certificate, opts VerifyOptions) Check {
	now := time.Now()
	fetch := opts.fetch
	if fetch == nil {
		fetch = func(ctx context.Context, address, method string, body []byte, contentType string) ([]byte, error) {
			return publicRequest(ctx, address, method, body, contentType, "", "", "")
		}
	}
	for _, b := range opts.Evidence {
		resp, e := verifiedOCSP(b, c, issuer, opts.At)
		if e != nil || resp.ThisUpdate.After(opts.At.Add(5*time.Minute)) || resp.NextUpdate.IsZero() || resp.NextUpdate.Before(opts.At) {
			continue
		}
		if resp.Status == ocsp.Revoked {
			return Failed
		}
		if resp.Status == ocsp.Good {
			return Passed
		}
	}
	if opts.Offline {
		return Unknown
	}
	// Current OCSP/CRL sources may drop revoked certificates once expired, so
	// they prove nothing for a certificate no longer valid today.
	if now.After(c.NotAfter) {
		return Unknown
	}
	for _, u := range c.OCSPServer {
		req, e := ocsp.CreateRequest(c, issuer, nil)
		if e != nil {
			continue
		}
		b, e := fetch(ctx, u, "POST", req, "application/ocsp-request")
		if e != nil {
			continue
		}
		resp, e := verifiedOCSP(b, c, issuer, now)
		if e != nil || resp.ThisUpdate.After(now.Add(5*time.Minute)) || resp.NextUpdate.IsZero() || resp.NextUpdate.Before(now) {
			continue
		}
		if resp.Status == ocsp.Revoked {
			return Failed
		}
		if resp.Status == ocsp.Good {
			return Passed
		}
	}
	for _, u := range c.CRLDistributionPoints {
		b, e := fetch(ctx, u, "GET", nil, "")
		if e != nil {
			continue
		}
		if p, _ := pem.Decode(b); p != nil {
			b = p.Bytes
		}
		crl, e := x509.ParseRevocationList(b)
		if e != nil || crl.CheckSignatureFrom(issuer) != nil || crl.ThisUpdate.After(now.Add(5*time.Minute)) || crl.NextUpdate.Before(now) {
			continue
		}
		for _, v := range crl.RevokedCertificateEntries {
			if v.SerialNumber.Cmp(c.SerialNumber) == 0 {
				return Failed
			}
		}
		return Passed
	}
	return Unknown
}
func publicRequest(ctx context.Context, address, method string, body []byte, contentType, user, password, bearer string) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if e != nil || req.URL.User != nil || req.URL.Fragment != "" || (req.URL.Scheme != "https" && req.URL.Scheme != "http") {
		return nil, fail(2, "url", "URL di servizio non valido")
	}
	if (user != "" || password != "" || bearer != "") && req.URL.Scheme != "https" {
		return nil, fail(2, "tls", "le credenziali richiedono HTTPS")
	}
	tr := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, e
		}
		ips, e := net.DefaultResolver.LookupIPAddr(ctx, host)
		if e != nil {
			// Nothing was sent yet: a local failure, not an unknown outcome.
			return nil, fail(4, "network", "nome del servizio non risolto")
		}
		for _, a := range ips {
			ip := a.IP
			if !publicIP(ip) {
				return nil, fail(4, "network", "indirizzo di rete non pubblico rifiutato")
			}
		}
		if len(ips) == 0 {
			return nil, fail(4, "network", "DNS privo di indirizzi")
		}
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if user != "" || password != "" {
		req.SetBasicAuth(user, password)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, e := client.Do(req)
	var refused *Error
	if errors.As(e, &refused) && refused.Kind == "network" {
		// Refused locally before connecting: nothing was sent.
		return nil, refused
	}
	if e != nil {
		// The request may have reached the service: a timestamp may exist.
		return nil, fail(4, "no_response", "servizio di verifica/marca senza risposta; nessun retry")
	}
	defer resp.Body.Close()
	// 5xx from a gateway, or 2xx other than 200, may hide a mark issued.
	if resp.StatusCode >= 500 || resp.StatusCode > 200 && resp.StatusCode < 300 {
		return nil, fail(4, "no_response", "servizio di verifica/marca: HTTP "+strconv.Itoa(resp.StatusCode)+", esito sconosciuto")
	}
	if resp.StatusCode != 200 {
		return nil, fail(4, "http", "servizio di verifica/marca: HTTP "+strconv.Itoa(resp.StatusCode))
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4_000_001))
	if e != nil || len(b) > 4_000_000 {
		return nil, fail(4, "no_response", "risposta di verifica/marca incompleta o troppo grande")
	}
	return b, nil
}

type pdfEnvelope struct {
	CMS, Content []byte
	RevisionEnd  int64
	Timestamp    bool
	// Key names the signature dictionary; DocMDP is the certification
	// permission P (1..3, or 0 for an ordinary signature).
	Key         string
	DocMDP      int
	DocMDPErr   string
	HasPermsMDP bool
	PermsDocMDP string
}

func pdfEnvelopes(data []byte) (out []pdfEnvelope, err error) {
	defer func() {
		if recover() != nil {
			out = nil
			err = fail(5, "pdf", "struttura PDF non supportata")
		}
	}()
	rdr, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return nil, fail(5, "pdf", "PDF non valido")
	}
	visited := map[string]bool{}
	values, keys, e := signatureValues(rdr)
	if e != nil {
		return nil, e
	}
	hasPermsMDP := false
	permsDocMDP := ""
	if perms := rdr.Trailer().Key("Root").Key("Perms"); perms.Kind() == pdf.Dict && slices.Contains(perms.Keys(), "DocMDP") {
		hasPermsMDP = true
		if id, gen, ok := perms.KeyRef("DocMDP"); ok && !perms.Key("DocMDP").IsNull() {
			permsDocMDP = signatureKey(id, gen)
		}
	}
	rootID, rootGen, _ := rdr.Trailer().KeyRef("Root")
	for field, v := range values {
		br := v.Key("ByteRange")
		if br.Len() != 4 {
			return nil, fail(5, "byterange", "ByteRange PDF non supportato")
		}
		a, b, c, d := br.Index(0).Int64(), br.Index(1).Int64(), br.Index(2).Int64(), br.Index(3).Int64()
		if a != 0 || b <= 0 || c <= b || d < 0 || c > int64(len(data)) || d > int64(len(data))-c {
			return nil, fail(5, "byterange", "ByteRange PDF fuori dai limiti")
		}
		// The only excluded bytes must be this signature's hex Contents value.
		gap := bytes.TrimSpace(data[b:c])
		if len(gap) < 2 || gap[0] != '<' || gap[len(gap)-1] != '>' {
			return nil, fail(5, "byterange", "il gap PDF non è un valore Contents esadecimale")
		}
		cms := []byte(v.Key("Contents").RawString())
		hexgap := bytes.Join(bytes.Fields(gap[1:len(gap)-1]), nil)
		gapDecoded := make([]byte, hex.DecodedLen(len(hexgap)))
		n, e := hex.Decode(gapDecoded, hexgap)
		if e != nil || !bytes.Equal(gapDecoded[:n], cms) {
			return nil, fail(5, "byterange", "il gap ByteRange non corrisponde al Contents della firma")
		}
		// The CMS may be BER with indefinite lengths. After it, the placeholder
		// holds zeros; InfoCert GoSign leaves one 0xFF byte before them.
		end, e := berEnd(cms, 0, 0)
		if e != nil {
			return nil, fail(5, "pdf_cms", "contenuto firma PDF non valido")
		}
		rest := cms[end:]
		if len(rest) > 0 && rest[0] == 0xff {
			rest = rest[1:]
		}
		if len(bytes.Trim(rest, "\x00")) != 0 {
			return nil, fail(5, "pdf_cms", "contenuto firma PDF non valido")
		}
		cms = cms[:end]
		// A signature covers a whole revision: the signed bytes end at %%EOF.
		if !bytes.HasSuffix(bytes.TrimRight(data[:c+d], pdfWhitespace), []byte("%%EOF")) {
			return nil, fail(5, "byterange", "la firma non copre una revisione completa del PDF")
		}
		identity := strconv.FormatInt(a, 10) + ":" + strconv.FormatInt(b, 10) + ":" + strconv.FormatInt(c, 10) + ":" + strconv.FormatInt(d, 10) + ":" + fingerprint(cms)
		if visited[identity] {
			continue
		}
		visited[identity] = true
		content := make([]byte, 0, b+d)
		content = append(content, data[:b]...)
		content = append(content, data[c:c+d]...)
		docTimestamp := v.Key("Type").Name() == "DocTimeStamp" || v.Key("SubFilter").Name() == "ETSI.RFC3161"
		docMDP, mdpErr := docMDPPermission(v, rootID, rootGen)
		errMsg := ""
		if mdpErr != nil {
			errMsg = mdpErr.Error()
		}
		out = append(out, pdfEnvelope{cms, content, c + d, docTimestamp, keys[field], docMDP, errMsg, hasPermsMDP, permsDocMDP})
	}
	return out, nil
}

const pdfWhitespace = "\x00\t\n\f\r "

// coversRest reports whether only PDF whitespace follows end: a final line
// break added after the last %%EOF does not change the document.
func coversRest(data []byte, end int64) bool {
	return end <= int64(len(data)) && len(bytes.Trim(data[end:], pdfWhitespace)) == 0
}

const maxSignatureFieldNodes = 100_000

// signatureValues returns the signature dictionaries of the document's
// signature fields. A signature dictionary no field refers to is not part of
// the document and must not count as a signature. An incomplete scan (beyond
// depth or field limits) returns an error instead of silently hiding fields.
func signatureValues(rdr *pdf.Reader) ([]pdf.Value, []string, error) {
	return signatureValuesLimit(rdr, maxSignatureFieldNodes)
}

func signatureValuesLimit(rdr *pdf.Reader, maxNodes int) ([]pdf.Value, []string, error) {
	var out []pdf.Value
	var keys []string
	seen := 0
	var walk func(fields pdf.Value, inherited string, depth int) error
	walk = func(fields pdf.Value, inherited string, depth int) error {
		if fields.Len() == 0 {
			return nil
		}
		if depth > 32 {
			return fail(5, "pdf", "albero dei campi firma PDF oltre il limite analizzabile")
		}
		for i := 0; i < fields.Len(); i++ {
			seen++
			if seen > maxNodes {
				return fail(5, "pdf", "numero di campi firma PDF oltre il limite analizzabile")
			}
			f := fields.Index(i)
			ft := f.Key("FT").Name()
			if ft == "" {
				ft = inherited
			}
			if ft == "Sig" && f.Key("V").Kind() == pdf.Dict {
				out = append(out, f.Key("V"))
				key := ""
				if id, gen, ok := f.KeyRef("V"); ok {
					key = signatureKey(id, gen)
				}
				keys = append(keys, key)
			}
			if e := walk(f.Key("Kids"), ft, depth+1); e != nil {
				return e
			}
		}
		return nil
	}
	if e := walk(rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields"), "", 0); e != nil {
		return nil, nil, e
	}
	return out, keys, nil
}

// pdfHasAnySignature reports whether the PDF contains any signature or
// document timestamp, either in AcroForm fields or as an orphan signature
// dictionary in the cross-reference table.
func pdfHasAnySignature(r *pdf.Reader) (bool, error) {
	// Reserve one slot for the new signature field so signing never pushes
	// a document past maxSignatureFieldNodes and fails post-sign verify.
	vals, _, e := signatureValuesLimit(r, maxSignatureFieldNodes-1)
	if e != nil {
		return false, e
	}
	if len(vals) > 0 {
		return true, nil
	}
	for _, x := range r.Xref() {
		v := r.Resolve(x.Ptr(), x.Ptr())
		if v.Kind() != pdf.Dict {
			continue
		}
		typ := v.Key("Type").Name()
		if typ == "Sig" || typ == "DocTimeStamp" {
			return true, nil
		}
		if !v.Key("ByteRange").IsNull() && !v.Key("Contents").IsNull() {
			return true, nil
		}
	}
	return false, nil
}

// checkUncertifiedInput verifies that a PDF has no existing signatures or
// timestamps (including orphan signature objects) before certifying it.
func checkUncertifiedInput(data []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = fail(2, "pdf", "struttura PDF non analizzabile")
		}
	}()
	r, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return fail(2, "pdf", "PDF non leggibile")
	}
	has, e := pdfHasAnySignature(r)
	if e != nil {
		return e
	}
	if has {
		return fail(2, "already_signed", "PDF già firmato: una firma di certificazione può essere solo la prima firma del documento")
	}
	return nil
}
func verifyPDF(ctx context.Context, data []byte, opts VerifyOptions) (Verification, error) {
	r := Verification{Format: "pades", Policy: opts.Policy, Outcome: "valid", Checks: map[string]Check{}}
	envs, e := pdfEnvelopes(data)
	if e != nil {
		return r, e
	}
	if len(envs) == 0 {
		r.Outcome = "unsigned"
		return r, nil
	}
	earliestEnd := int64(math.MaxInt64)
	docMDPCount := 0
	hasPermsMDP := false
	matchedPermsMDP := false
	for _, env := range envs {
		if env.RevisionEnd < earliestEnd {
			earliestEnd = env.RevisionEnd
		}
		if env.HasPermsMDP {
			hasPermsMDP = true
		}
		if !env.Timestamp && (env.DocMDP > 0 || env.DocMDPErr != "") {
			docMDPCount++
		}
	}
	latest := int64(0)
	// For each envelope: its signature reports and whether it verified.
	reports := make([][]int, len(envs))
	valid := make([]bool, len(envs))
	for n, env := range envs {
		if env.RevisionEnd > latest {
			latest = env.RevisionEnd
		}
		if env.Timestamp {
			t, e := checkToken(env.CMS, env.Content)
			if e != nil {
				return r, e
			}
			tr := timestampReport(ctx, t, opts)
			valid[n] = tr.Checks["signature"] == Passed && tr.Checks["imprint"] == Passed
			r.Timestamps = append(r.Timestamps, tr)
			continue
		}
		sd, e := parseCMS(env.CMS)
		if e != nil {
			return r, e
		}
		p, e := cryptoCMS(env.CMS)
		if e != nil {
			return r, fail(5, "pdf_cms", "CMS PDF non valido")
		}
		p.Content = env.Content
		ss, e := verifySigners(ctx, sd, p, env.Content, opts, "", 0)
		if e != nil {
			return r, e
		}
		valid[n] = true
		for i := range ss {
			ss[i].RevisionEnd = env.RevisionEnd
			ss[i].CoversCurrent = coversRest(data, env.RevisionEnd)
			if env.DocMDPErr != "" {
				ss[i].Checks["doc_mdp"] = Failed
				ss[i].Warnings = append(ss[i].Warnings, env.DocMDPErr)
			} else if env.DocMDP > 0 {
				if env.RevisionEnd != earliestEnd || docMDPCount > 1 {
					ss[i].Checks["doc_mdp"] = Failed
					ss[i].Warnings = append(ss[i].Warnings, "firma DocMDP non valida: la certificazione deve essere unica e la prima firma del documento")
				} else if env.HasPermsMDP {
					if env.PermsDocMDP == "" || env.PermsDocMDP != env.Key {
						ss[i].Checks["doc_mdp"] = Failed
						ss[i].Warnings = append(ss[i].Warnings, "firma DocMDP non corrisponde a /Perms /DocMDP nel catalogo")
					} else {
						matchedPermsMDP = true
						ss[i].DocMDP = env.DocMDP
					}
				}
			}
			valid[n] = valid[n] && ss[i].Checks["signature"] == Passed
			reports[n] = append(reports[n], len(r.Signatures)+i)
		}
		r.Signatures = append(r.Signatures, ss...)
	}
	if hasPermsMDP && !matchedPermsMDP {
		r.Checks["doc_mdp"] = Failed
		r.Warnings = append(r.Warnings, "riferimento /Perms /DocMDP nel catalogo non valido")
	}
	if len(envs) > 1 {
		r.Checks["revision_modifications"] = laterRevisions(data, envs, valid, reports, &r)
	}
	if !coversRest(data, latest) {
		allowed, e := dssOnlyUpdate(data, latest)
		if e == nil && allowed {
			r.Checks["latest_revision_covered"] = NA
			r.Checks["validation_data_update"] = Passed
			r.Warnings = append(r.Warnings, "revisione finale non firmata: verificata equivalenza del documento salvo dati DSS")
		} else {
			r.Checks["latest_revision_covered"] = Failed
			reason := "differenze non classificate"
			if e != nil {
				reason = e.Error()
			}
			r.Warnings = append(r.Warnings, "revisione finale non firmata rifiutata ("+strconv.FormatInt(int64(len(data))-latest, 10)+" byte dopo l'ultima firma): "+reason)
		}
	} else {
		r.Checks["latest_revision_covered"] = Passed
	}
	finishVerification(&r)
	return r, nil
}

// laterRevisions checks, for every signature followed by later ones, that the
// later signed revisions changed nothing but what later valid signatures may
// add; a certification with P=1 allows no later signature at all.
func laterRevisions(data []byte, envs []pdfEnvelope, valid []bool, reports [][]int, r *Verification) Check {
	result := Passed
	for n, env := range envs {
		later := map[string]bool{}
		last := env.RevisionEnd
		for m, other := range envs {
			if other.RevisionEnd <= env.RevisionEnd {
				continue
			}
			last = max(last, other.RevisionEnd)
			if valid[m] && other.Key != "" && env.DocMDP != 1 {
				later[other.Key] = true
			}
		}
		if last == env.RevisionEnd {
			continue
		}
		check := Passed
		e := changesBetween(data, env.RevisionEnd, last, later)
		if e == nil && env.DocMDP == 1 {
			e = fail(5, "pdf_revision", "modifica dopo la firma: altre firme dopo una certificazione che non ammette modifiche")
		}
		if e != nil {
			check = Failed
			if ExitCode(e) != 5 || !strings.HasPrefix(e.Error(), "modifica dopo la firma") {
				check = Unknown
			}
		}
		for _, i := range reports[n] {
			r.Signatures[i].Checks["later_revisions"] = check
			if e != nil {
				r.Signatures[i].Warnings = append(r.Signatures[i].Warnings, e.Error())
			}
		}
		if check == Failed || check == Unknown && result == Passed {
			result = check
		}
	}
	return result
}
func isPDF(b []byte) bool { return bytes.HasPrefix(b, []byte("%PDF-")) }
func readLimited(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, fail(2, "input", "input non leggibile")
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 20_000_000 {
		return nil, fail(2, "input", "serve un file regolare fino a 20 MB")
	}
	b, e := io.ReadAll(io.LimitReader(f, 20_000_001))
	if e != nil || len(b) > 20_000_000 {
		return nil, fail(2, "input", "lettura input incompleta o troppo grande")
	}
	return b, nil
}
func verifySucceeded(r Verification) bool {
	if r.Outcome == "valid" {
		return true
	}
	if r.Outcome != "indeterminate" || r.Policy != "integrity" || r.Checks["revision_modifications"] != Unknown {
		return false
	}
	copy := r
	copy.Checks = map[string]Check{}
	for k, v := range r.Checks {
		copy.Checks[k] = v
	}
	delete(copy.Checks, "revision_modifications")
	// The same undecided comparison, recorded on each earlier signature.
	copy.Signatures = append([]SignatureReport(nil), r.Signatures...)
	for i, s := range copy.Signatures {
		if s.Checks["later_revisions"] == Unknown {
			copy.Signatures[i].Checks = map[string]Check{}
			for k, v := range s.Checks {
				if k != "later_revisions" {
					copy.Signatures[i].Checks[k] = v
				}
			}
		}
	}
	finishVerification(&copy)
	return copy.Outcome == "valid"
}
func signatureCount(ss []SignatureReport) int {
	n := len(ss)
	for _, s := range ss {
		n += signatureCount(s.CounterSignatures)
	}
	return n
}
func hasTimestamps(r Verification) bool {
	if len(r.Timestamps) > 0 {
		return true
	}
	for _, s := range r.Signatures {
		if len(s.Timestamps) > 0 {
			return true
		}
	}
	return false
}

// Empty EKU is conventional for document certificates; an EKU restriction must
// explicitly permit documents. TLS/code/email/OCSP/Any EKUs alone do not do so.
func documentCertificateUsage(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return true
	}
	documentOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	microsoftDocumentOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 12}
	for _, oid := range c.UnknownExtKeyUsage {
		if oid.Equal(documentOID) || oid.Equal(microsoftDocumentOID) {
			return true
		}
	}
	return false
}

func publicIP(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range []string{"100.64.0.0/10", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16", "0.0.0.0/8", "192.0.0.0/24", "198.18.0.0/15"} {
		if netip.MustParsePrefix(prefix).Contains(address) {
			return false
		}
	}
	return true
}
