package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/digitorus/pdf"
	pdfsign "github.com/digitorus/pdfsign/sign"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

type TSAClient struct {
	URL, User, Password string
	Request             func(context.Context, []byte) ([]byte, error)
}

func parseTimestampToken(token []byte) (*timestamp.Timestamp, error) {
	sd, e := parseCMS(token)
	if e != nil {
		return nil, e
	}
	if !sd.Content.Type.Equal(oidTSTInfo) {
		return nil, fail(5, "timestamp", "content type del token non valido")
	}
	sd.CRLs = asn1.RawValue{}
	view, e := encodeCMS(sd)
	if e != nil {
		return nil, e
	}
	t, e := timestamp.Parse(view)
	if e != nil {
		if t, e = parsePSSTimestampToken(sd); e != nil {
			return nil, e
		}
	}
	t.RawToken = bytes.Clone(token)
	return t, nil
}

// parsePSSTimestampToken verifies a token signed with RSASSA-PSS, which the
// timestamp library cannot verify, then lets it read the TSTInfo from a copy
// without certificates (it then skips its own signature check).
func parsePSSTimestampToken(sd cmsSigned) (*timestamp.Timestamp, error) {
	invalid := fail(5, "timestamp", "firma del token temporale non valida")
	if len(sd.Signers) != 1 || !sd.Signers[0].Algorithm.Algorithm.Equal(oidRSAPSS) {
		return nil, invalid
	}
	der, e := encodeCMS(sd)
	if e != nil {
		return nil, invalid
	}
	p, e := pkcs7.Parse(der)
	if e != nil {
		return nil, invalid
	}
	cert := signerCert(sd.Signers[0], p.Certificates)
	if cert == nil {
		return nil, invalid
	}
	if ok, _ := verifySignerCompat(sd.Signers[0], cert, p.Content); !ok {
		return nil, invalid
	}
	bare := sd
	bare.Certificates = asn1.RawValue{}
	view, e := encodeCMS(bare)
	if e != nil {
		return nil, invalid
	}
	t, e := timestamp.Parse(view)
	if e != nil {
		return nil, invalid
	}
	t.Certificates = p.Certificates
	t.AddTSACertificate = true
	return t, nil
}
func parseTimestampReply(b []byte) (*timestamp.Timestamp, error) {
	var reply struct {
		Status asn1.RawValue
		Token  asn1.RawValue `asn1:"optional"`
	}
	if rest, e := asn1.Unmarshal(b, &reply); e != nil || len(rest) != 0 {
		return nil, fail(5, "timestamp", "risposta RFC3161 non valida")
	}
	var status int
	if _, e := asn1.Unmarshal(reply.Status.Bytes, &status); e != nil || status < 0 || status > 1 || len(reply.Token.FullBytes) == 0 {
		return nil, fail(5, "timestamp", "marca RFC3161 non concessa")
	}
	return parseTimestampToken(reply.Token.FullBytes)
}

// replyRefused reports a well-formed RFC 3161 reply that is a final refusal:
// a TimeStampResp holding only PKIStatusInfo, with status rejection (2), an
// optional statusString of UTF8Strings and an optional failInfo bit string,
// nothing else. Waiting (3), revocation states and anything malformed or
// contradictory stay unknown. encoding/asn1 ignores extra elements in a
// SEQUENCE, so each level is walked by hand.
func replyRefused(b []byte) bool {
	outer, ok := derSequence(b)
	if !ok || len(outer) != 1 {
		return false
	}
	info, ok := derSequence(outer[0].FullBytes)
	if !ok || len(info) == 0 || len(info) > 3 {
		return false
	}
	var status int
	if info[0].Class != asn1.ClassUniversal || info[0].Tag != asn1.TagInteger {
		return false
	}
	if rest, e := asn1.Unmarshal(info[0].FullBytes, &status); e != nil || len(rest) != 0 || status != 2 {
		return false
	}
	next := info[1:]
	if len(next) > 0 && next[0].Class == asn1.ClassUniversal && next[0].Tag == asn1.TagSequence {
		texts, ok := derSequence(next[0].FullBytes)
		if !ok || len(texts) == 0 {
			return false
		}
		for _, t := range texts {
			if t.Class != asn1.ClassUniversal || t.Tag != asn1.TagUTF8String || t.IsCompound || !utf8.Valid(t.Bytes) {
				return false
			}
		}
		next = next[1:]
	}
	if len(next) > 0 {
		var bits asn1.BitString
		if next[0].Class != asn1.ClassUniversal || next[0].Tag != asn1.TagBitString {
			return false
		}
		if rest, e := asn1.Unmarshal(next[0].FullBytes, &bits); e != nil || len(rest) != 0 {
			return false
		}
		next = next[1:]
	}
	return len(next) == 0
}

// derSequence splits a DER SEQUENCE into its elements, refusing trailing data.
func derSequence(b []byte) ([]asn1.RawValue, bool) {
	var seq asn1.RawValue
	if rest, e := asn1.Unmarshal(b, &seq); e != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, false
	}
	var out []asn1.RawValue
	for body := seq.Bytes; len(body) > 0; {
		var el asn1.RawValue
		rest, e := asn1.Unmarshal(body, &el)
		if e != nil {
			return nil, false
		}
		out = append(out, el)
		body = rest
	}
	return out, true
}

func (t TSAClient) exchange(ctx context.Context, request []byte) ([]byte, error) {
	q, e := timestamp.ParseRequest(request)
	if e != nil {
		return nil, fail(2, "tsa_request", "richiesta RFC3161 non valida")
	}
	var b []byte
	if t.Request != nil {
		b, e = t.Request(ctx, request)
	} else {
		if !strings.HasPrefix(t.URL, "https://") {
			return nil, fail(2, "tsa_url", "configurare un endpoint TSA HTTPS")
		}
		b, e = publicRequest(ctx, t.URL, "POST", request, "application/timestamp-query", t.User, t.Password, "")
	}
	if e != nil {
		return nil, e
	}
	ts, e := parseTimestampReply(b)
	if e != nil {
		// Only an explicit refusal proves that no mark exists; an answer that
		// cannot be read may hide one the TSA already issued.
		if replyRefused(b) {
			return nil, fail(5, "timestamp", "marca RFC3161 rifiutata dalla TSA")
		}
		return nil, fail(4, "no_response", "risposta della TSA illeggibile: la marca potrebbe essere stata emessa; nessun retry")
	}
	if !bytes.Equal(q.HashedMessage, ts.HashedMessage) || q.HashAlgorithm != ts.HashAlgorithm || q.Nonce == nil || ts.Nonce == nil || q.Nonce.Cmp(ts.Nonce) != 0 {
		return nil, fail(5, "timestamp_binding", "nonce o impronta RFC3161 non corrispondente")
	}
	if len(ts.Certificates) == 0 {
		return nil, fail(5, "timestamp", "certificato TSA mancante")
	}
	if ts.Time.After(time.Now().Add(5 * time.Minute)) {
		return nil, fail(5, "timestamp_time", "ora TSA nel futuro")
	}
	return b, nil
}
func (t TSAClient) Stamp(ctx context.Context, data []byte) ([]byte, error) {
	n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, e
	}
	req, e := timestamp.CreateRequest(bytes.NewReader(data), &timestamp.RequestOptions{Hash: crypto.SHA256, Certificates: true, Nonce: n})
	if e != nil {
		return nil, e
	}
	return t.exchange(ctx, req)
}
func (t TSAClient) Token(ctx context.Context, data []byte) ([]byte, error) {
	b, e := t.Stamp(ctx, data)
	if e != nil {
		return nil, e
	}
	ts, e := parseTimestampReply(b)
	if e != nil {
		return nil, e
	}
	if _, e = checkToken(ts.RawToken, data); e != nil {
		return nil, e
	}
	return ts.RawToken, nil
}

type tsdBody struct {
	Version  int
	Content  []byte
	Evidence asn1.RawValue `asn1:"tag:0"`
}
type tsAndCRL struct {
	Token asn1.RawValue
	CRL   asn1.RawValue `asn1:"optional"`
}

func makeTSD(data, token []byte) ([]byte, error) {
	var raw asn1.RawValue
	if rest, e := asn1.Unmarshal(token, &raw); e != nil || len(rest) != 0 {
		return nil, fail(5, "timestamp", "token temporale non valido")
	}
	evidence, e := asn1.Marshal([]tsAndCRL{{Token: raw}})
	if e != nil {
		return nil, e
	}
	var seq asn1.RawValue
	asn1.Unmarshal(evidence, &seq)
	body, e := asn1.Marshal(tsdBody{1, data, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: seq.Bytes}})
	if e != nil {
		return nil, e
	}
	return asn1.Marshal(cmsOuter{oidTSD, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: body}})
}
func parseTSD(data []byte) ([]byte, [][]byte, error) {
	var outer cmsOuter
	if rest, e := asn1.Unmarshal(data, &outer); e != nil || len(rest) != 0 || !outer.Type.Equal(oidTSD) {
		return nil, nil, fail(5, "tsd", "contenitore TSD non valido")
	}
	var body tsdBody
	if rest, e := asn1.Unmarshal(outer.Content.Bytes, &body); e != nil || len(rest) != 0 || body.Version != 1 {
		return nil, nil, fail(8, "tsd", "variante TSD non supportata (metadati/dataUri o versione)")
	}
	seq := body.Evidence
	seq.Class = 0
	seq.Tag = 16
	seq.FullBytes = nil
	der, _ := asn1.Marshal(seq)
	var evidence []tsAndCRL
	if rest, e := asn1.Unmarshal(der, &evidence); e != nil || len(rest) != 0 || len(evidence) != 1 {
		return nil, nil, fail(8, "tsd", "catene di rinnovo TSD non ancora supportate")
	}
	return body.Content, [][]byte{evidence[0].Token.FullBytes}, nil
}
func verifyTSD(ctx context.Context, data []byte, opts VerifyOptions) (Verification, error) {
	r := Verification{Format: "tsd", Policy: opts.Policy, Checks: map[string]Check{}, Outcome: "valid"}
	content, tokens, e := parseTSD(data)
	if e != nil {
		return r, e
	}
	if opts.HasData && !bytes.Equal(content, opts.Data) {
		return r, fail(5, "document_binding", "contenuto TSD diverso dai dati --data")
	}
	for _, token := range tokens {
		ts, e := checkToken(token, content)
		if e != nil {
			return r, e
		}
		r.Timestamps = append(r.Timestamps, timestampReport(ctx, ts, opts))
	}
	finishVerification(&r)
	return r, nil
}

// The PDF engine has no TSA callback. An ephemeral loopback bridge keeps outbound
// credentials, nonce checks and public-network policy in our own TSA client.
// It accepts exactly one RFC3161 request on an unguessable path; no automatic TSA retry.
func pdfTimestamp(ctx context.Context, data []byte, tsa TSAClient) (outputBytes []byte, resultError error) {
	defer func() {
		if recover() != nil {
			outputBytes = nil
			resultError = fail(5, "pdf_timestamp", "PDF non supportato dal motore di marcatura")
		}
	}()
	rdr, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return nil, fail(5, "pdf", "PDF non valido")
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return nil, fail(4, "bridge", "bridge TSA locale non disponibile")
	}
	random := make([]byte, 32)
	if _, e = rand.Read(random); e != nil {
		listener.Close()
		return nil, e
	}
	path := "/" + hex.EncodeToString(random)
	var calls atomic.Int32
	var bridgeError atomic.Pointer[error]
	server := &http.Server{ReadTimeout: 10 * time.Second, WriteTimeout: 50 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) != 1 {
			http.Error(w, "retry refused", 409)
			return
		}
		body, e := io.ReadAll(io.LimitReader(r.Body, 65537))
		if e != nil || len(body) > 65536 {
			http.Error(w, "bad request", 400)
			return
		}
		q, e := timestamp.ParseRequest(body)
		if e != nil {
			http.Error(w, "bad RFC3161 request", 400)
			return
		}
		if q.Nonce == nil {
			q.Nonce, e = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
			if e != nil {
				http.Error(w, "nonce unavailable", 500)
				return
			}
			body, e = q.Marshal()
			if e != nil {
				http.Error(w, "bad request", 400)
				return
			}
		}
		result, e := tsa.exchange(ctx, body)
		if e != nil {
			// The PDF engine only sees an HTTP error: keep ours, so an
			// unknown TSA outcome is not reported as a local failure.
			bridgeError.Store(&e)
			http.Error(w, "TSA request failed", 502)
			return
		}
		// The PDF dependency recognises only status=0. Preserve the signed token
		// while adapting a successful grantedWithMods reply to its internal API.
		ts, e := parseTimestampReply(result)
		if e != nil {
			http.Error(w, "bad TSA token", 502)
			return
		}
		var token asn1.RawValue
		asn1.Unmarshal(ts.RawToken, &token)
		adapted := struct {
			Status struct{ Value int }
			Token  asn1.RawValue
		}{Token: token}
		result, e = asn1.Marshal(adapted)
		if e != nil {
			http.Error(w, "reply unavailable", 500)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.Write(result)
	})}
	go server.Serve(listener)
	defer server.Close()
	var output bytes.Buffer
	signing := pdfsign.SignData{Signature: pdfsign.SignDataSignature{CertType: pdfsign.TimeStampSignature}, DigestAlgorithm: crypto.SHA256, TSA: pdfsign.TSA{URL: "http://" + listener.Addr().String() + path}}
	if e = pdfsign.Sign(bytes.NewReader(data), &output, rdr, int64(len(data)), signing); e != nil {
		if be := bridgeError.Load(); be != nil {
			return nil, *be
		}
		return nil, fail(5, "pdf_timestamp", "creazione timestamp PDF fallita; nessun retry remoto")
	}
	return output.Bytes(), nil
}
