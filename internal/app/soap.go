package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const DefaultEndpoint = "https://arss.arubapec.it/ArubaSignService/ArubaSignService"
const soapNS = "http://arubasignservice.arubapec.it/"

type Element struct {
	XMLName  xml.Name
	Text     string    `xml:",chardata"`
	Children []Element `xml:",any"`
}

func el(name, text string, children ...Element) Element {
	return Element{XMLName: xml.Name{Local: name}, Text: text, Children: children}
}
func (e Element) find(name string) []Element {
	var out []Element
	if e.XMLName.Local == name {
		out = append(out, e)
	}
	for _, c := range e.Children {
		out = append(out, c.find(name)...)
	}
	return out
}
func (e Element) value(name string) string {
	found := e.find(name)
	if len(found) > 0 {
		return found[0].Text
	}
	return ""
}
func ident(tag string, c Credentials, otp string) Element {
	return el(tag, "", el("otpPwd", otp), el("typeHSM", "cosign"), el("typeOtpAuth", c.Domain), el("user", c.User), el("userPWD", c.Password))
}

type SOAPClient struct {
	Endpoint string
	HTTP     *http.Client
	// ClockSkew is local time minus the Aruba server Date header, from the last response that carried one.
	ClockSkew      time.Duration
	ClockSkewKnown bool
}

func NewSOAP(endpoint string) (*SOAPClient, error) {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return nil, fail(2, "endpoint", "endpoint HTTPS non valido")
	}
	// No secrets sent to arbitrary hosts specified by an untrusted config.
	if u.Hostname() != "arss.arubapec.it" {
		return nil, fail(8, "endpoint", "endpoint non presente nell’allowlist ARSS")
	}
	if u.EscapedPath() != "/ArubaSignService/ArubaSignService" {
		return nil, fail(2, "endpoint", "percorso del servizio ARSS non valido")
	}
	return &SOAPClient{Endpoint: endpoint, HTTP: &http.Client{Timeout: 75 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (s *SOAPClient) Call(ctx context.Context, operation string, children ...Element) (Element, error) {
	op := el(operation, "", children...)
	op.XMLName.Space = soapNS
	wire, err := xml.Marshal(op)
	if err != nil {
		return Element{}, fail(2, "encode", "richiesta XML non valida")
	}
	body := append([]byte(`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>`), wire...)
	body = append(body, []byte(`</soap:Body></soap:Envelope>`)...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint, bytes.NewReader(body))
	if err != nil {
		return Element{}, fail(2, "request", "richiesta non valida")
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `""`)
	sent := time.Now()
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return Element{}, fail(4, "remote_outcome_unknown", "esito remoto sconosciuto: richiesta non ripetuta")
	}
	defer resp.Body.Close()
	if server, e := http.ParseTime(resp.Header.Get("Date")); e == nil {
		// The Date header has one-second resolution; compare it with the midpoint of the round trip.
		s.ClockSkew = sent.Add(time.Since(sent) / 2).Sub(server).Truncate(time.Second)
		s.ClockSkewKnown = true
	}
	if resp.StatusCode >= 500 || resp.StatusCode > 200 && resp.StatusCode < 300 {
		// A gateway may answer 5xx after forwarding the request to Aruba, and
		// an accepted request without a readable result (202, 204) may have
		// produced a signature too.
		return Element{}, fail(4, "remote_outcome_unknown", "servizio Aruba: errore HTTP "+strconv.Itoa(resp.StatusCode)+", esito sconosciuto; richiesta non ripetuta")
	}
	if resp.StatusCode != 200 {
		return Element{}, fail(4, "remote_http", "servizio Aruba: errore HTTP; richiesta non ripetuta")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64_000_001))
	if err != nil || len(data) > 64_000_000 {
		return Element{}, fail(4, "response", "risposta Aruba incompleta o troppo grande")
	}
	if bytes.Contains(bytes.ToUpper(data), []byte("<!DOCTYPE")) || bytes.Contains(bytes.ToUpper(data), []byte("<!ENTITY")) {
		return Element{}, fail(4, "xml", "risposta XML non consentita")
	}
	var root Element
	d := xml.NewDecoder(bytes.NewReader(data))
	depth, count := 0, 0
	for {
		token, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return root, fail(4, "xml", "risposta XML non valida")
		}
		switch token.(type) {
		case xml.StartElement:
			depth++
			count++
			if depth > 128 || count > 100_000 {
				return root, fail(4, "xml", "limiti struttura XML superati")
			}
		case xml.EndElement:
			depth--
		case xml.Directive:
			return root, fail(4, "xml", "direttiva XML non consentita")
		}
	}
	if xml.Unmarshal(data, &root) != nil {
		return root, fail(4, "xml", "risposta XML non valida")
	}
	if len(root.find("Fault")) > 0 {
		return root, fail(4, "soap_fault", "Aruba ha restituito un errore SOAP")
	}
	status := root.value("status")
	if status != "" && status != "OK" {
		code := root.value("return_code")
		if len(code) > 8 || strings.Trim(code, "0123456789") != "" {
			code = "non disponibile"
		}
		return root, fail(4, "aruba_rejected", "richiesta Aruba rifiutata (codice "+code+"); nessun retry")
	}
	return root, nil
}

type Certificate struct {
	ID   string
	Cert *x509.Certificate
}

func (s *SOAPClient) Certificate(ctx context.Context, c Credentials, pin string) (Certificate, error) {
	r, err := s.Call(ctx, "listCert", ident("Identity", c, ""))
	if err != nil {
		return Certificate{}, err
	}
	var all []Certificate
	for _, tag := range []string{"app1", "app2", "certs"} {
		for _, v := range r.find(tag) {
			id := v.value("id")
			b, e := decode64(v.value("value"))
			if id == "" || e != nil {
				continue
			}
			cert, e := x509.ParseCertificate(b)
			if e != nil {
				continue
			}
			duplicate := false
			for _, v := range all {
				if v.ID == id {
					duplicate = true
				}
			}
			if !duplicate {
				all = append(all, Certificate{id, cert})
			}
		}
	}
	if pin != "" {
		for _, v := range all {
			if v.ID == pin || fingerprint(v.Cert.Raw) == pin {
				return v, nil
			}
		}
		return Certificate{}, fail(2, "certificate", "certificato configurato non trovato")
	}
	if len(all) != 1 {
		return Certificate{}, fail(2, "certificate", "selezionare esplicitamente il certificato nel profilo")
	}
	return all[0], nil
}
func decode64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
}
func (s *SOAPClient) Session(ctx context.Context, c Credentials, otp string) (string, error) {
	r, e := s.Call(ctx, "opensession", ident("Identity", c, otp))
	if e != nil {
		return "", e
	}
	id := strings.TrimSpace(r.value("return"))
	if id == "" || len(id) > 512 || strings.ContainsAny(id, "<>\r\n") {
		return "", fail(3, "session", "sessione Aruba non disponibile")
	}
	return id, nil
}
func (s *SOAPClient) Close(ctx context.Context, c Credentials, id string) {
	if id != "" {
		s.Call(ctx, "closesession", ident("Identity", c, ""), el("sessionid", id))
	}
}
func signParams(data []byte, c Credentials, certID, otp, session string) Element {
	return el("SignRequestV2", "", el("binaryinput", base64.StdEncoding.EncodeToString(data)), el("certID", certID), ident("identity", c, otp), el("requiredmark", "false"), el("session_id", session), el("transport", "BYNARYNET"))
}

// Sign produces CAdES envelopes remotely. PAdES is assembled locally and
// only its digest is signed, with SignPKCS7Hash.
func (s *SOAPClient) Sign(ctx context.Context, data []byte, c Credentials, certID, otp, session string, cosign bool) ([]byte, error) {
	op := "pkcs7signV2"
	params := []Element{signParams(data, c, certID, otp, session), el("detached", "false")}
	if cosign {
		op = "addpkcs7sign"
	} else {
		params = append(params, el("returnder", "true"))
	}
	return s.binaryOutput(ctx, op, params...)
}

// SignPKCS7Hash asks for a detached CMS over a SHA-256 digest computed
// locally, without signing-time (the PDF carries /M). The signature
// timestamp comes from the account configuration: requiredmark=true is
// answered with "Generic error" (verified live on 23 November 2026), so the
// caller checks the mark in the result instead.
func (s *SOAPClient) SignPKCS7Hash(ctx context.Context, digest []byte, c Credentials, certID, otp, session string) ([]byte, error) {
	return s.binaryOutput(ctx, "pkcs7signhash", signParams(digest, c, certID, otp, session), el("countersignature", "false"), el("excludeSigningTime", "true"))
}
func (s *SOAPClient) binaryOutput(ctx context.Context, op string, params ...Element) ([]byte, error) {
	r, e := s.Call(ctx, op, params...)
	if e != nil {
		return nil, e
	}
	b, e := decode64(r.value("binaryoutput"))
	if e != nil || len(b) == 0 {
		return nil, fail(4, "response", "Aruba non ha restituito un documento firmato")
	}
	return b, nil
}
func (s *SOAPClient) SignHash(ctx context.Context, digest []byte, c Credentials, certID, otp, session string) ([]byte, error) {
	req := el("SignHashRequest", "", el("certID", certID), el("hash", base64.StdEncoding.EncodeToString(digest)), el("hashtype", "SHA256"), ident("identity", c, otp), el("requirecert", "false"), el("session_id", session))
	r, e := s.Call(ctx, "signhash", req)
	if e != nil {
		return nil, e
	}
	b, e := decode64(r.value("signature"))
	if e != nil || len(b) == 0 {
		return nil, fail(4, "response", "firma remota dell’impronta mancante")
	}
	return b, nil
}
