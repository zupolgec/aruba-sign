package app

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	cscSpecVersion  = "2.0.0.0"
	cscMaxBodyBytes = 1 << 20 // 1 MiB
	cscMaxHashes    = 64

	// Standard OIDs used by CSC API v2.0 / ETSI TS 119 432.
	oidSHA256               = "2.16.840.1.101.3.4.2.1"
	oidRSAEncryption        = "1.2.840.113549.1.1.1"
	oidSHA256WithRSA        = "1.2.840.113549.1.1.11"
	oidECPublicKey          = "1.2.840.10045.2.1"
	oidECDSAWithSHA256      = "1.2.840.10045.4.3.2"
	oidCurveP256            = "1.2.840.10045.3.1.7"
	oidCurveP384            = "1.3.132.0.34"
	oidCurveP521            = "1.3.132.0.35"
	cscDefaultListen        = "127.0.0.1:8080"
	cscDefaultSADTTL        = 60 * time.Second
	cscMinSADTTL            = 10 * time.Second
	cscMaxSADTTL            = 5 * time.Minute
	cscDefaultCertCacheTTL  = time.Hour
	cscDefaultOAuthClientID = "aruba-sign"
	cscOAuthTokenTTL        = time.Hour
)

// CSC API v2.0 JSON structures.

type cscErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

type cscInfoRequest struct {
	Lang string `json:"lang,omitempty"`
}

type cscSignAlgorithms struct {
	Algos []string `json:"algos"`
}

type cscInfoResponse struct {
	Specs                     string            `json:"specs"`
	Name                      string            `json:"name"`
	Region                    string            `json:"region"`
	Lang                      string            `json:"lang"`
	Description               string            `json:"description"`
	AuthType                  []string          `json:"authType"`
	OAuth2                    string            `json:"oauth2,omitempty"`
	AsynchronousOperationMode bool              `json:"asynchronousOperationMode"`
	Methods                   []string          `json:"methods"`
	SignAlgorithms            cscSignAlgorithms `json:"signAlgorithms"`
}

type cscCredentialsListRequest struct {
	UserID         string `json:"userID,omitempty"`
	CredentialInfo bool   `json:"credentialInfo,omitempty"`
	Certificates   string `json:"certificates,omitempty"`
	CertInfo       bool   `json:"certInfo,omitempty"`
	AuthInfo       bool   `json:"authInfo,omitempty"`
	OnlyValid      bool   `json:"onlyValid,omitempty"`
	Lang           string `json:"lang,omitempty"`
	PageToken      string `json:"pageToken,omitempty"`
	MaxResults     int    `json:"maxResults,omitempty"`
	ClientData     string `json:"clientData,omitempty"`
}

type cscCredentialsListResponse struct {
	CredentialIDs   []string                    `json:"credentialIDs"`
	CredentialInfos []cscCredentialInfoResponse `json:"credentialInfos,omitempty"`
	NextPageToken   string                      `json:"nextPageToken,omitempty"`
	OnlyValid       bool                        `json:"onlyValid,omitempty"`
}

type cscCredentialsInfoRequest struct {
	CredentialID string `json:"credentialID"`
	Certificates string `json:"certificates,omitempty"`
	CertInfo     bool   `json:"certInfo,omitempty"`
	AuthInfo     bool   `json:"authInfo,omitempty"`
	Lang         string `json:"lang,omitempty"`
	ClientData   string `json:"clientData,omitempty"`
}

type cscKeyInfo struct {
	Status string   `json:"status"`
	Algo   []string `json:"algo"`
	Len    int      `json:"len"`
	Curve  string   `json:"curve,omitempty"`
}

type cscCertInfo struct {
	Status       string   `json:"status"`
	Certificates []string `json:"certificates,omitempty"`
	IssuerDN     string   `json:"issuerDN,omitempty"`
	SerialNumber string   `json:"serialNumber,omitempty"`
	SubjectDN    string   `json:"subjectDN,omitempty"`
	ValidFrom    string   `json:"validFrom,omitempty"`
	ValidTo      string   `json:"validTo,omitempty"`
}

type cscAuthObject struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
	Format      string `json:"format,omitempty"`
	Generator   string `json:"generator,omitempty"`
}

type cscAuthInfo struct {
	Mode       string          `json:"mode"`
	Expression string          `json:"expression,omitempty"`
	Objects    []cscAuthObject `json:"objects,omitempty"`
}

type cscCredentialInfoResponse struct {
	CredentialID string      `json:"credentialID,omitempty"`
	Description  string      `json:"description,omitempty"`
	Key          cscKeyInfo  `json:"key"`
	Cert         cscCertInfo `json:"cert"`
	Auth         cscAuthInfo `json:"auth"`
	SCAL         string      `json:"SCAL"`
	Multisign    int         `json:"multisign"`
	Lang         string      `json:"lang,omitempty"`
}

type cscAuthDataItem struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

// cscAuthorizeRequest accepts canonical CSC v2.0 fields (hashes,
// hashAlgorithmOID, authData) as well as CSC v1/pyHanko field aliases (hash,
// hashAlgo, OTP) for broad client interoperability, rejecting conflicting pairs.
type cscAuthorizeRequest struct {
	CredentialID     string            `json:"credentialID"`
	NumSignatures    int               `json:"numSignatures"`
	Hashes           []string          `json:"hashes,omitempty"`
	Hash             []string          `json:"hash,omitempty"`
	HashAlgorithmOID string            `json:"hashAlgorithmOID,omitempty"`
	HashAlgo         string            `json:"hashAlgo,omitempty"`
	AuthData         []cscAuthDataItem `json:"authData,omitempty"`
	OTP              string            `json:"OTP,omitempty"`
	PIN              string            `json:"PIN,omitempty"`
	ValidityPeriod   int               `json:"validityPeriod,omitempty"`
	Description      string            `json:"description,omitempty"`
	ClientData       string            `json:"clientData,omitempty"`
}

type cscAuthorizeResponse struct {
	SAD       string `json:"SAD"`
	ExpiresIn int    `json:"expiresIn"`
}

// cscSignHashRequest accepts canonical CSC v2.0 fields (hashes,
// hashAlgorithmOID) as well as CSC v1/pyHanko field aliases (hash, hashAlgo).
type cscSignHashRequest struct {
	CredentialID     string   `json:"credentialID"`
	SAD              string   `json:"SAD"`
	Hashes           []string `json:"hashes,omitempty"`
	Hash             []string `json:"hash,omitempty"`
	HashAlgorithmOID string   `json:"hashAlgorithmOID,omitempty"`
	HashAlgo         string   `json:"hashAlgo,omitempty"`
	SignAlgo         string   `json:"signAlgo"`
	SignAlgoParams   string   `json:"signAlgoParams,omitempty"`
	OperationMode    string   `json:"operationMode,omitempty"`
	ClientData       string   `json:"clientData,omitempty"`
}

type cscSignHashResponse struct {
	Signatures []string `json:"signatures"`
}

type cscOAuthTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope,omitempty"`
}

// validateLoopbackListen enforces that the CSC bridge binds exclusively to a
// loopback interface (127.0.0.1, ::1, or localhost). Empty host (all interfaces)
// and any non-loopback address are rejected.
func validateLoopbackListen(addr string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return "", fail(2, "listen", "valore non valido per --listen: usare host:porta su loopback (es. 127.0.0.1:8080)")
	}
	if host == "" {
		return "", fail(2, "listen", "il server CSC locale non può ascoltare su tutte le interfacce: usare 127.0.0.1:<porta> o [::1]:<porta>")
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fail(2, "listen", "il server CSC locale accetta solo indirizzi di loopback (127.0.0.1, ::1, localhost)")
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func randomSecretToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// generateEphemeralLoopbackTLS creates an in-memory ephemeral ECDSA P-256 root
// CA (CA:TRUE) and signs a separate loopback server leaf certificate (CA:FALSE)
// valid for 127.0.0.1, ::1 and localhost. Returning a non-CA leaf signed by an
// ephemeral CA is required by strict verifiers such as rustls-webpki (which
// reject self-signed CA:TRUE end-entity certificates with CaUsedAsEndEntity).
// Only the public CA PEM is returned for optional export; private keys never
// leave memory.
func generateEphemeralLoopbackTLS() (tls.Certificate, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	caSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	if leafSerial.Cmp(caSerial) == 0 {
		leafSerial.Add(leafSerial, big.NewInt(1))
	}

	now := time.Now().UTC()
	caPubDER, err := x509.MarshalPKIXPublicKey(&caKey.PublicKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caSKI := sha256.Sum256(caPubDER)

	caTmpl := &x509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{
			CommonName:   "aruba-sign local CSC root CA",
			Organization: []string{"aruba-sign"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          caSKI[:20],
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	leafTmpl := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject: pkix.Name{
			CommonName:   "aruba-sign local CSC bridge",
			Organization: []string{"aruba-sign"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        caCert.SubjectKeyId,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}
	return tlsCert, caPEM, nil
}

// sadEntry represents one SCAL2 Signature Activation Data grant in memory.
type sadEntry struct {
	CredentialID  string
	Hashes        [][]byte
	HashAlgoOID   string
	NumSignatures int
	OTP           string
	ExpiresAt     time.Time
	Consumed      bool
}

type sadStore struct {
	mu      sync.Mutex
	entries map[[32]byte]*sadEntry
	now     func() time.Time
}

func newSADStore(now func() time.Time) *sadStore {
	if now == nil {
		now = time.Now
	}
	return &sadStore{
		entries: map[[32]byte]*sadEntry{},
		now:     now,
	}
}

func (s *sadStore) issue(credID string, hashes [][]byte, hashAlgoOID, otp string, ttl time.Duration) (string, int, error) {
	token, err := randomSecretToken()
	if err != nil {
		return "", 0, err
	}
	key := sha256.Sum256([]byte(token))
	copied := make([][]byte, len(hashes))
	for i, h := range hashes {
		copied[i] = append([]byte(nil), h...)
	}
	now := s.now()
	exp := now.Add(ttl)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	s.entries[key] = &sadEntry{
		CredentialID:  credID,
		Hashes:        copied,
		HashAlgoOID:   hashAlgoOID,
		NumSignatures: len(copied),
		OTP:           otp,
		ExpiresAt:     exp,
	}
	return token, int(ttl.Seconds()), nil
}

var (
	errSADInvalid      = errors.New("SAD non valido")
	errSADExpired      = errors.New("SAD scaduto")
	errSADConsumed     = errors.New("SAD già utilizzato")
	errSADCredMismatch = errors.New("SAD non corrisponde a credentialID")
	errSADHashMismatch = errors.New("SAD non corrisponde agli hash richiesti")
	errSADAlgoMismatch = errors.New("SAD non corrisponde a hashAlgorithmOID")
)

// consume verifies every SCAL2 binding and atomically marks the SAD as used so
// concurrent replays can never invoke Aruba SignHash twice.
func (s *sadStore) consume(token, credID string, hashes [][]byte, hashAlgoOID string) (otp string, err error) {
	if token == "" {
		return "", errSADInvalid
	}
	key := sha256.Sum256([]byte(token))
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)

	entry, ok := s.entries[key]
	if !ok {
		return "", errSADInvalid
	}
	if entry.Consumed {
		return "", errSADConsumed
	}
	if !now.Before(entry.ExpiresAt) {
		delete(s.entries, key)
		return "", errSADExpired
	}
	if entry.CredentialID != credID {
		return "", errSADCredMismatch
	}
	if hashAlgoOID != "" && entry.HashAlgoOID != "" && hashAlgoOID != entry.HashAlgoOID {
		return "", errSADAlgoMismatch
	}
	if len(entry.Hashes) != len(hashes) {
		return "", errSADHashMismatch
	}
	for i := range entry.Hashes {
		if !bytes.Equal(entry.Hashes[i], hashes[i]) {
			return "", errSADHashMismatch
		}
	}

	entry.Consumed = true
	otp = entry.OTP
	entry.OTP = ""
	return otp, nil
}

func (s *sadStore) pruneLocked(now time.Time) {
	for k, e := range s.entries {
		// Keep consumed tombstones briefly until expiry so immediate replays get
		// a clear "already used" error; purge once expired.
		if !now.Before(e.ExpiresAt) {
			e.OTP = ""
			delete(s.entries, k)
		}
	}
}

// authTokenStore holds the static/generated Bearer token (also acting as OAuth2
// client_secret) and any dynamically issued OAuth2 client_credentials tokens.
type authTokenStore struct {
	staticToken string
	clientID    string
	now         func() time.Time
	mu          sync.Mutex
	oauthTokens map[[32]byte]time.Time
}

func newAuthTokenStore(staticToken, clientID string, now func() time.Time) *authTokenStore {
	if clientID == "" {
		clientID = cscDefaultOAuthClientID
	}
	if now == nil {
		now = time.Now
	}
	return &authTokenStore{
		staticToken: staticToken,
		clientID:    clientID,
		now:         now,
		oauthTokens: map[[32]byte]time.Time{},
	}
}

func (a *authTokenStore) validateBearer(token string) bool {
	if token == "" {
		return false
	}
	if a.staticToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.staticToken)) == 1 {
		return true
	}
	key := sha256.Sum256([]byte(token))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.oauthTokens[key]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(a.oauthTokens, key)
		return false
	}
	return true
}

func (a *authTokenStore) validateClient(clientID, clientSecret string) bool {
	if a.staticToken == "" || clientID == "" || clientSecret == "" {
		return false
	}
	okID := subtle.ConstantTimeCompare([]byte(clientID), []byte(a.clientID)) == 1
	okSec := subtle.ConstantTimeCompare([]byte(clientSecret), []byte(a.staticToken)) == 1
	return okID && okSec
}

func (a *authTokenStore) issueOAuthToken(ttl time.Duration) (string, int, error) {
	tok, err := randomSecretToken()
	if err != nil {
		return "", 0, err
	}
	key := sha256.Sum256([]byte(tok))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, exp := range a.oauthTokens {
		if !now.Before(exp) {
			delete(a.oauthTokens, k)
		}
	}
	a.oauthTokens[key] = now.Add(ttl)
	return tok, int(ttl.Seconds()), nil
}

// Helper functions for CSC protocol parsing, validation and response encoding.

func writeCSCJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeCSCError(w http.ResponseWriter, status int, code, desc string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="aruba-sign-csc", error="`+code+`"`)
	}
	writeCSCJSON(w, status, cscErrorResponse{
		Error:            code,
		ErrorDescription: desc,
	})
}

func decodeCSCJSON(w http.ResponseWriter, r *http.Request, allowEmpty bool, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, cscMaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return errors.New("corpo richiesta illeggibile o troppo grande")
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if allowEmpty {
			return nil
		}
		return errors.New("corpo JSON mancante")
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		media := strings.TrimSpace(strings.Split(ct, ";")[0])
		if !strings.EqualFold(media, "application/json") {
			return errors.New("Content-Type deve essere application/json")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(target); err != nil {
		return errors.New("JSON richiesta non valido")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("dati JSON finali inattesi")
	}
	return nil
}

func normalizeCSCHashes(hashes, hashAlias []string) ([][]byte, error) {
	var raw []string
	switch {
	case len(hashes) > 0 && len(hashAlias) > 0:
		if len(hashes) != len(hashAlias) {
			return nil, errors.New("campi hashes e hash incoerenti")
		}
		for i := range hashes {
			if hashes[i] != hashAlias[i] {
				return nil, errors.New("campi hashes e hash incoerenti")
			}
		}
		raw = hashes
	case len(hashes) > 0:
		raw = hashes
	case len(hashAlias) > 0:
		raw = hashAlias
	default:
		return nil, errors.New("parametro hashes mancante o vuoto")
	}
	if len(raw) > cscMaxHashes {
		return nil, errors.New("troppi hash nella stessa richiesta (massimo 64)")
	}
	out := make([][]byte, len(raw))
	for i, s := range raw {
		if s == "" {
			return nil, errors.New("hash vuoto non ammesso")
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, errors.New("hash non codificato in base64 valido")
		}
		if len(b) != sha256.Size {
			return nil, errors.New("lunghezza hash non valida per SHA-256 (attesi 32 byte)")
		}
		out[i] = b
	}
	return out, nil
}

func normalizeCSCHashAlgo(hashAlgorithmOID, hashAlgo string) (string, error) {
	if hashAlgorithmOID != "" && hashAlgo != "" && hashAlgorithmOID != hashAlgo {
		return "", errors.New("campi hashAlgorithmOID e hashAlgo incoerenti")
	}
	oid := hashAlgorithmOID
	if oid == "" {
		oid = hashAlgo
	}
	if oid == "" {
		return oidSHA256, nil
	}
	if oid != oidSHA256 {
		return "", errors.New("algoritmo di hash non supportato: usare SHA-256 (" + oidSHA256 + ")")
	}
	return oid, nil
}

func extractCSCOTP(authData []cscAuthDataItem, topOTP string) (string, error) {
	var fromAuthData string
	for _, item := range authData {
		if strings.EqualFold(strings.TrimSpace(item.ID), "OTP") {
			val := strings.TrimSpace(item.Value)
			if fromAuthData != "" && fromAuthData != val {
				return "", errors.New("valori OTP multipli incoerenti in authData")
			}
			fromAuthData = val
		}
	}
	topOTP = strings.TrimSpace(topOTP)
	if fromAuthData != "" && topOTP != "" && fromAuthData != topOTP {
		return "", errors.New("valori OTP incoerenti tra authData e OTP")
	}
	otp := fromAuthData
	if otp == "" {
		otp = topOTP
	}
	if otp != "" {
		if (len(otp) != 6 && len(otp) != 8) || strings.Trim(otp, "0123456789") != "" {
			return "", errors.New("formato OTP non valido: attese 6 o 8 cifre numeriche")
		}
	}
	return otp, nil
}

func cscKeyMetadata(pub crypto.PublicKey, valid bool) cscKeyInfo {
	status := "disabled"
	if valid {
		status = "enabled"
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return cscKeyInfo{
			Status: status,
			Algo:   []string{oidSHA256WithRSA, oidRSAEncryption},
			Len:    k.N.BitLen(),
		}
	case *ecdsa.PublicKey:
		curve := ""
		switch k.Curve {
		case elliptic.P256():
			curve = oidCurveP256
		case elliptic.P384():
			curve = oidCurveP384
		case elliptic.P521():
			curve = oidCurveP521
		}
		return cscKeyInfo{
			Status: status,
			Algo:   []string{oidECDSAWithSHA256, oidECPublicKey},
			Len:    k.Curve.Params().BitSize,
			Curve:  curve,
		}
	default:
		return cscKeyInfo{Status: "disabled"}
	}
}

func validateCSCSignAlgo(pub crypto.PublicKey, signAlgo, signAlgoParams string) error {
	if signAlgo == "" {
		return errors.New("parametro signAlgo obbligatorio")
	}
	if signAlgoParams != "" {
		// Accept DER NULL (05 00) for RSA PKCS#1 v1.5 compatibility; reject PSS/other parameters.
		b, err := base64.StdEncoding.DecodeString(signAlgoParams)
		if err != nil || !bytes.Equal(b, []byte{0x05, 0x00}) {
			return errors.New("parametri signAlgoParams non supportati")
		}
	}
	switch pub.(type) {
	case *rsa.PublicKey:
		if signAlgo != oidSHA256WithRSA && signAlgo != oidRSAEncryption {
			return errors.New("signAlgo non supportato per chiave RSA (supportati: " + oidSHA256WithRSA + ", " + oidRSAEncryption + ")")
		}
		return nil
	case *ecdsa.PublicKey:
		if signAlgo != oidECDSAWithSHA256 && signAlgo != oidECPublicKey {
			return errors.New("signAlgo non supportato per chiave ECDSA (supportati: " + oidECDSAWithSHA256 + ", " + oidECPublicKey + ")")
		}
		return nil
	default:
		return errors.New("tipo chiave pubblica non supportato")
	}
}

func verifyRawSignature(pub crypto.PublicKey, digest, sig []byte) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return errors.New("firma ECDSA non valida")
		}
		return nil
	default:
		return errors.New("chiave pubblica non supportata")
	}
}

func formatCSCSerial(n *big.Int) string {
	if n == nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(n.Bytes()))
}

func formatCSCTime(t time.Time) string {
	return t.UTC().Format("20060102150405Z")
}
