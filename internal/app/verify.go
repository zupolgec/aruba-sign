package app

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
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
		q := *p
		q.Content = content
		index := -1
		for j, s := range p.Signers {
			if bytes.Equal(s.EncryptedDigest, si.Signature) && s.IssuerAndSerialNumber.SerialNumber.Cmp(si.Issuer.Serial) == 0 {
				index = j
				break
			}
		}
		if index < 0 {
			return nil, fail(5, "signer", "firmatario CMS non corrispondente")
		}
		q.Signers = p.Signers[index : index+1]
		// CurrentTime prevents pkcs7 from using the unauthenticated trust of signingTime.
		if q.VerifyWithOpts(x509.VerifyOptions{CurrentTime: opts.At}) != nil {
			report.Checks["signature"] = Failed
		} else {
			report.Checks["signature"] = Passed
		}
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
				report.CounterSignatures, e = verifySigners(ctx, childSD, cp, si.Signature, opts, report.ID, depth+1)
				if e != nil {
					return nil, e
				}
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
			return nil, e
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
	if e != nil {
		return nil, fail(4, "network", "servizio di verifica/marca non raggiungibile; nessun retry")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fail(4, "http", "servizio di verifica/marca: HTTP "+strconv.Itoa(resp.StatusCode))
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4_000_001))
	if e != nil || len(b) > 4_000_000 {
		return nil, fail(4, "response", "risposta di verifica/marca incompleta o troppo grande")
	}
	return b, nil
}

type pdfEnvelope struct {
	CMS, Content []byte
	RevisionEnd  int64
	Timestamp    bool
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
	for _, x := range rdr.Xref() {
		v := rdr.Resolve(x.Ptr(), x.Ptr())
		if v.Key("Type").Name() != "Sig" && v.Key("Type").Name() != "DocTimeStamp" && (v.Key("ByteRange").IsNull() || v.Key("Contents").IsNull()) {
			continue
		}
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
		var raw asn1.RawValue
		rest, e := asn1.Unmarshal(cms, &raw)
		if e != nil || len(bytes.Trim(rest, "\x00")) != 0 {
			return nil, fail(5, "pdf_cms", "contenuto firma PDF non valido")
		}
		cms = raw.FullBytes
		identity := strconv.FormatInt(a, 10) + ":" + strconv.FormatInt(b, 10) + ":" + strconv.FormatInt(c, 10) + ":" + strconv.FormatInt(d, 10) + ":" + fingerprint(cms)
		if visited[identity] {
			continue
		}
		visited[identity] = true
		content := make([]byte, 0, b+d)
		content = append(content, data[:b]...)
		content = append(content, data[c:c+d]...)
		out = append(out, pdfEnvelope{cms, content, c + d, v.Key("Type").Name() == "DocTimeStamp"})
	}
	return out, nil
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
	latest := int64(0)
	for _, env := range envs {
		if env.RevisionEnd > latest {
			latest = env.RevisionEnd
		}
		if env.Timestamp {
			t, e := checkToken(env.CMS, env.Content)
			if e != nil {
				return r, e
			}
			r.Timestamps = append(r.Timestamps, timestampReport(ctx, t, opts))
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
		for i := range ss {
			ss[i].RevisionEnd = env.RevisionEnd
			ss[i].CoversCurrent = env.RevisionEnd == int64(len(data))
		}
		r.Signatures = append(r.Signatures, ss...)
	}
	if latest != int64(len(data)) {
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
	// Do not infer modification permissions or revision safety from valid CMS alone.
	if len(envs) > 1 {
		r.Checks["revision_modifications"] = Unknown
		r.Warnings = append(r.Warnings, "firme verificate sulle rispettive revisioni; analisi semantica DocMDP/FieldMDP non completa")
	}
	finishVerification(&r)
	return r, nil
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
