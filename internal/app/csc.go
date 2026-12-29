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
	"net/url"
	"strconv"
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
	cscDefaultListen               = "127.0.0.1:8080"
	cscDefaultSADTTL               = 60 * time.Second
	cscMinSADTTL                   = 10 * time.Second
	cscMaxSADTTL                   = 5 * time.Minute
	cscDefaultCertCacheTTL         = time.Hour
	cscDefaultOAuthClientID        = "aruba-sign"
	cscOAuthTokenTTL               = time.Hour
	cscOAuthAuthCodeTTL            = 2 * time.Minute
	cscOAuthRefreshTokenTTL        = 30 * 24 * time.Hour
	cscMaxPendingAuthCodes         = 256
	cscDefaultApprovalTimeout      = 180 * time.Second
	cscMinApprovalTimeout          = 30 * time.Second
	cscMaxApprovalTimeout          = 10 * time.Minute
	cscDefaultApprovalPollInterval = time.Second
	cscOOBCallbackPath             = "/csc/v2/oob/sidetone/callback"
	cscMaxPendingHandles           = 256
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

// cscAuthorizePendingResponse is returned with HTTP 202 Accepted when OOB user
// authorization is pending (CSC API v2.0 §11.9 / §11.10).
type cscAuthorizePendingResponse struct {
	Handle string `json:"handle"`
}

type cscAuthorizeCheckRequest struct {
	Handle     string `json:"handle"`
	ClientData string `json:"clientData,omitempty"`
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
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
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

// validateListenAddr validates --listen; non-loopback addresses require explicit
// opt-in via allowNonLoopback (for container / reverse-proxy deployments).
func validateListenAddr(addr string, allowNonLoopback bool) (string, error) {
	if !allowNonLoopback {
		return validateLoopbackListen(addr)
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return "", fail(2, "listen", "valore non valido per --listen: usare host:porta (es. 0.0.0.0:8080)")
	}
	if host == "" {
		return net.JoinHostPort("0.0.0.0", port), nil
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return net.JoinHostPort(ip.String(), port), nil
	}
	if strings.ContainsAny(host, " \t\r\n/@?#") {
		return "", fail(2, "listen", "host non valido per --listen")
	}
	return net.JoinHostPort(host, port), nil
}

// validatePublicURL validates --public-url (must be an https:// origin/base URL
// without credentials, query, or fragment).
func validatePublicURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fail(2, "public_url", "valore mancante per --public-url")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", fail(2, "public_url", "valore non valido per --public-url: serve un indirizzo https:// con host valido")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fail(2, "public_url", "--public-url non può contenere credenziali, query o frammenti")
	}
	return strings.TrimRight(u.String(), "/"), nil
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
	Password      string // ephemeral per-signature Aruba password from Passkey PRF; wiped on consume/expiry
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

func (s *sadStore) issue(credID string, hashes [][]byte, hashAlgoOID, otp, password string, ttl time.Duration) (string, int, error) {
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
		Password:      password,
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
func (s *sadStore) consume(token, credID string, hashes [][]byte, hashAlgoOID string) (otp, password string, err error) {
	if token == "" {
		return "", "", errSADInvalid
	}
	key := sha256.Sum256([]byte(token))
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)

	entry, ok := s.entries[key]
	if !ok {
		return "", "", errSADInvalid
	}
	if entry.Consumed {
		return "", "", errSADConsumed
	}
	if !now.Before(entry.ExpiresAt) {
		entry.OTP = ""
		entry.Password = ""
		delete(s.entries, key)
		return "", "", errSADExpired
	}
	if entry.CredentialID != credID {
		return "", "", errSADCredMismatch
	}
	if hashAlgoOID != "" && entry.HashAlgoOID != "" && hashAlgoOID != entry.HashAlgoOID {
		return "", "", errSADAlgoMismatch
	}
	if len(entry.Hashes) != len(hashes) {
		return "", "", errSADHashMismatch
	}
	for i := range entry.Hashes {
		if !bytes.Equal(entry.Hashes[i], hashes[i]) {
			return "", "", errSADHashMismatch
		}
	}

	entry.Consumed = true
	otp = entry.OTP
	password = entry.Password
	entry.OTP = ""
	entry.Password = ""
	return otp, password, nil
}

func (s *sadStore) pruneLocked(now time.Time) {
	for k, e := range s.entries {
		// Keep consumed tombstones briefly until expiry so immediate replays get
		// a clear "already used" error; purge once expired.
		if !now.Before(e.ExpiresAt) {
			e.OTP = ""
			e.Password = ""
			delete(s.entries, k)
		}
	}
}

// authHandleEntry holds a pending OOB authorization transaction with full SCAL2
// binding until it is atomically exchanged for a SAD (or denied/expired).
type authHandleEntry struct {
	CredentialID  string
	Hashes        [][]byte
	HashAlgoOID   string
	NumSignatures int
	Description   string
	SADTTL        time.Duration
	EventID       string
	CorrelationID string
	TxTokenHash   [32]byte
	Mode          OOBApprovalMode
	CreatedAt     time.Time
	ExpiresAt     time.Time
	LastPollAt    time.Time
	PollInFlight  bool
	Status        OOBStatusKind
	ReplyOTP      string
	ReplyPassword string // ephemeral per-signature Aruba password decrypted by Passkey PRF; wiped on consume/expiry
	Consumed      bool
	Withdrawn     bool
}

type authCheckOutcome int

const (
	authCheckPending authCheckOutcome = iota
	authCheckApproved
	authCheckDenied
	authCheckInvalidOTP
	authCheckExpired
	authCheckInvalid
)

type authCheckResult struct {
	Outcome       authCheckOutcome
	CredentialID  string
	Hashes        [][]byte
	HashAlgoOID   string
	SADTTL        time.Duration
	OTP           string
	Password      string
	CancelEventID string
}

type authHandleStore struct {
	mu        sync.Mutex
	entries   map[[32]byte]*authHandleEntry
	byEventID map[string][32]byte
	byTxHash  map[[32]byte][32]byte
	now       func() time.Time
}

func newAuthHandleStore(now func() time.Time) *authHandleStore {
	if now == nil {
		now = time.Now
	}
	return &authHandleStore{
		entries:   map[[32]byte]*authHandleEntry{},
		byEventID: map[string][32]byte{},
		byTxHash:  map[[32]byte][32]byte{},
		now:       now,
	}
}

func (a *authHandleStore) create(credID string, hashes [][]byte, hashAlgoOID, description string, sadTTL time.Duration, eventID, correlationID, txToken string, mode OOBApprovalMode, ttl time.Duration) (string, error) {
	handle, err := randomSecretToken()
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(handle))
	copied := make([][]byte, len(hashes))
	for i, h := range hashes {
		copied[i] = append([]byte(nil), h...)
	}
	now := a.now()
	var txHash [32]byte
	if txToken != "" {
		txHash = sha256.Sum256([]byte(txToken))
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.entries) >= cscMaxPendingHandles {
		return "", errors.New("troppe richieste di autorizzazione pendenti")
	}
	a.entries[key] = &authHandleEntry{
		CredentialID:  credID,
		Hashes:        copied,
		HashAlgoOID:   hashAlgoOID,
		NumSignatures: len(copied),
		Description:   sanitizeNotificationText(description, 200),
		SADTTL:        sadTTL,
		EventID:       eventID,
		CorrelationID: correlationID,
		TxTokenHash:   txHash,
		Mode:          mode,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
		Status:        OOBStatusPending,
	}
	if eventID != "" {
		a.byEventID[eventID] = key
	}
	if txToken != "" {
		a.byTxHash[txHash] = key
	}
	return handle, nil
}

func (a *authHandleStore) peekByTx(txToken string) (*authHandleEntry, bool) {
	if txToken == "" {
		return nil, false
	}
	txHash := sha256.Sum256([]byte(txToken))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	key, ok := a.byTxHash[txHash]
	if !ok {
		return nil, false
	}
	entry, ok := a.entries[key]
	if !ok || entry.Consumed || entry.Status != OOBStatusPending || !now.Before(entry.ExpiresAt) {
		return nil, false
	}
	cp := *entry
	cp.ReplyOTP = ""
	cp.ReplyPassword = ""
	return &cp, true
}

func (a *authHandleStore) approveByTx(txToken, otp, password string) (eventID, credID string, ok bool) {
	if txToken == "" || otp == "" {
		return "", "", false
	}
	txHash := sha256.Sum256([]byte(txToken))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	key, exists := a.byTxHash[txHash]
	if !exists {
		return "", "", false
	}
	entry, exists := a.entries[key]
	if !exists || entry.Consumed || entry.Status != OOBStatusPending || !now.Before(entry.ExpiresAt) {
		return "", "", false
	}
	entry.Status = OOBStatusReplied
	entry.ReplyOTP = otp
	entry.ReplyPassword = password
	delete(a.byTxHash, txHash)
	if !entry.Withdrawn && entry.EventID != "" {
		entry.Withdrawn = true
		eventID = entry.EventID
	}
	return eventID, entry.CredentialID, true
}

func (a *authHandleStore) denyByTx(txToken string) (eventID, credID string, ok bool) {
	if txToken == "" {
		return "", "", false
	}
	txHash := sha256.Sum256([]byte(txToken))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	key, exists := a.byTxHash[txHash]
	if !exists {
		return "", "", false
	}
	entry, exists := a.entries[key]
	if !exists || entry.Consumed || entry.Status != OOBStatusPending || !now.Before(entry.ExpiresAt) {
		return "", "", false
	}
	entry.Status = OOBStatusDenied
	entry.ReplyOTP = ""
	entry.ReplyPassword = ""
	delete(a.byTxHash, txHash)
	if !entry.Withdrawn && entry.EventID != "" {
		entry.Withdrawn = true
		eventID = entry.EventID
	}
	return eventID, entry.CredentialID, true
}

// applyCallback records an OOB answer delivered via webhook callback.
// Returns true if a pending, unexpired handle was updated; idempotent on replays.
func (a *authHandleStore) applyCallback(eventID, correlationID string, st OOBStatus) bool {
	if eventID == "" || st.Status == OOBStatusPending {
		return false
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	key, ok := a.byEventID[eventID]
	if !ok {
		return false
	}
	entry, ok := a.entries[key]
	if !ok || entry.Consumed || entry.Status != OOBStatusPending || !now.Before(entry.ExpiresAt) {
		return false
	}
	if correlationID != "" && entry.CorrelationID != "" && correlationID != entry.CorrelationID {
		return false
	}
	entry.Status = st.Status
	if st.Status == OOBStatusReplied {
		entry.ReplyOTP = st.Text
	}
	return true
}

// checkAndConsume inspects a pending handle, polling the OOB backend outside
// the lock when due, and atomically consumes the handle upon terminal state.
// If scopedCredID is non-empty, handles belonging to other credentials are rejected.
func (a *authHandleStore) checkAndConsume(handle, scopedCredID string, pollFn func(credID, eventID string) (OOBStatus, error), pollInterval time.Duration) (authCheckResult, []oobCancelItem) {
	if handle == "" {
		return authCheckResult{Outcome: authCheckInvalid}, nil
	}
	key := sha256.Sum256([]byte(handle))
	now := a.now()

	a.mu.Lock()
	expiredToCancel := a.sweepExpiredLocked(now)

	entry, ok := a.entries[key]
	if !ok || entry.Consumed {
		a.mu.Unlock()
		return authCheckResult{Outcome: authCheckInvalid}, expiredToCancel
	}
	if scopedCredID != "" && entry.CredentialID != scopedCredID {
		a.mu.Unlock()
		return authCheckResult{Outcome: authCheckInvalid}, expiredToCancel
	}
	if !now.Before(entry.ExpiresAt) {
		cancelItem := a.markTerminalLocked(key, entry, true)
		a.mu.Unlock()
		return authCheckResult{Outcome: authCheckExpired, CancelEventID: cancelItem.EventID, CredentialID: cancelItem.CredentialID}, expiredToCancel
	}

	var pollEventID, pollCredID string
	if entry.Status == OOBStatusPending && pollFn != nil && entry.EventID != "" && !entry.PollInFlight {
		if entry.LastPollAt.IsZero() || pollInterval <= 0 || !now.Before(entry.LastPollAt.Add(pollInterval)) {
			entry.LastPollAt = now
			entry.PollInFlight = true
			pollEventID = entry.EventID
			pollCredID = entry.CredentialID
		}
	}
	a.mu.Unlock()

	if pollEventID != "" {
		polled, err := pollFn(pollCredID, pollEventID)
		a.mu.Lock()
		if cur, exists := a.entries[key]; exists {
			cur.PollInFlight = false
			if err == nil && polled.Status != OOBStatusPending && cur.Status == OOBStatusPending && !cur.Consumed {
				cur.Status = polled.Status
				if polled.Status == OOBStatusReplied {
					cur.ReplyOTP = polled.Text
				}
			}
		}
		a.mu.Unlock()
	}

	now = a.now()
	a.mu.Lock()
	defer a.mu.Unlock()

	entry, ok = a.entries[key]
	if !ok || entry.Consumed {
		return authCheckResult{Outcome: authCheckInvalid}, expiredToCancel
	}
	if !now.Before(entry.ExpiresAt) {
		cancelItem := a.markTerminalLocked(key, entry, true)
		return authCheckResult{Outcome: authCheckExpired, CancelEventID: cancelItem.EventID, CredentialID: cancelItem.CredentialID}, expiredToCancel
	}

	switch entry.Status {
	case OOBStatusPending:
		return authCheckResult{Outcome: authCheckPending}, expiredToCancel

	case OOBStatusApproved:
		if entry.Mode != OOBModeApproval {
			cancelItem := a.markTerminalLocked(key, entry, true)
			return authCheckResult{Outcome: authCheckDenied, CancelEventID: cancelItem.EventID, CredentialID: cancelItem.CredentialID}, expiredToCancel
		}
		res := authCheckResult{
			Outcome:      authCheckApproved,
			CredentialID: entry.CredentialID,
			Hashes:       entry.Hashes,
			HashAlgoOID:  entry.HashAlgoOID,
			SADTTL:       entry.SADTTL,
		}
		a.markTerminalLocked(key, entry, false)
		return res, expiredToCancel

	case OOBStatusReplied:
		if entry.Mode != OOBModeReply {
			cancelItem := a.markTerminalLocked(key, entry, true)
			return authCheckResult{Outcome: authCheckDenied, CancelEventID: cancelItem.EventID, CredentialID: cancelItem.CredentialID}, expiredToCancel
		}
		otp, valid := normalizeOOBReplyOTP(entry.ReplyOTP)
		if !valid {
			cancelItem := a.markTerminalLocked(key, entry, true)
			return authCheckResult{Outcome: authCheckInvalidOTP, CancelEventID: cancelItem.EventID, CredentialID: cancelItem.CredentialID}, expiredToCancel
		}
		res := authCheckResult{
			Outcome:      authCheckApproved,
			CredentialID: entry.CredentialID,
			Hashes:       entry.Hashes,
			HashAlgoOID:  entry.HashAlgoOID,
			SADTTL:       entry.SADTTL,
			OTP:          otp,
			Password:     entry.ReplyPassword,
		}
		a.markTerminalLocked(key, entry, false)
		return res, expiredToCancel

	case OOBStatusExpired:
		cancelItem := a.markTerminalLocked(key, entry, true)
		return authCheckResult{Outcome: authCheckExpired, CancelEventID: cancelItem.EventID, CredentialID: cancelItem.CredentialID}, expiredToCancel

	default:
		// OOBStatusDenied, OOBStatusCanceled, or any unknown state.
		cancelItem := a.markTerminalLocked(key, entry, true)
		return authCheckResult{Outcome: authCheckDenied, CancelEventID: cancelItem.EventID, CredentialID: cancelItem.CredentialID}, expiredToCancel
	}
}

type oobCancelItem struct {
	CredentialID string
	EventID      string
}

func (a *authHandleStore) markTerminalLocked(key [32]byte, entry *authHandleEntry, wantCancel bool) oobCancelItem {
	entry.Consumed = true
	entry.ReplyOTP = ""
	entry.ReplyPassword = ""
	if entry.EventID != "" {
		delete(a.byEventID, entry.EventID)
	}
	var zeroHash [32]byte
	if entry.TxTokenHash != zeroHash {
		delete(a.byTxHash, entry.TxTokenHash)
	}
	var out oobCancelItem
	if wantCancel && !entry.Withdrawn && entry.EventID != "" {
		entry.Withdrawn = true
		out = oobCancelItem{CredentialID: entry.CredentialID, EventID: entry.EventID}
	}
	delete(a.entries, key)
	return out
}

func (a *authHandleStore) sweepExpired() []oobCancelItem {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sweepExpiredLocked(a.now())
}

func (a *authHandleStore) sweepExpiredLocked(now time.Time) []oobCancelItem {
	var toCancel []oobCancelItem
	for k, e := range a.entries {
		if !now.Before(e.ExpiresAt) {
			if item := a.markTerminalLocked(k, e, true); item.EventID != "" {
				toCancel = append(toCancel, item)
			}
		}
	}
	return toCancel
}

func (a *authHandleStore) cancelAllPending() []oobCancelItem {
	a.mu.Lock()
	defer a.mu.Unlock()
	var toCancel []oobCancelItem
	for k, e := range a.entries {
		if !e.Consumed && e.Status == OOBStatusPending {
			if item := a.markTerminalLocked(k, e, true); item.EventID != "" {
				toCancel = append(toCancel, item)
			}
		} else {
			a.markTerminalLocked(k, e, false)
		}
	}
	return toCancel
}

// normalizeOOBReplyOTP cleans spaces from a typed push-notification OTP reply
// and enforces strictly 6 or 8 ASCII digits (Aruba OTP format).
func normalizeOOBReplyOTP(raw string) (string, bool) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
	if (len(cleaned) != 6 && len(cleaned) != 8) || strings.Trim(cleaned, "0123456789") != "" {
		return "", false
	}
	return cleaned, true
}

func shortHashFingerprint(digest []byte) string {
	h := hex.EncodeToString(digest)
	if len(h) <= 16 {
		return h
	}
	return h[:8] + "…" + h[len(h)-8:]
}

func sanitizeNotificationText(s string, maxRunes int) string {
	var b strings.Builder
	prevSpace := false
	count := 0
	for _, r := range strings.TrimSpace(s) {
		if r < 32 || r == 127 || (r >= 0x80 && r < 0xa0) {
			r = ' '
		}
		if r == ' ' {
			if prevSpace {
				continue
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
		if count >= maxRunes {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

// formatOOBPrompt builds a clear, bounded push notification body describing the
// CSC signing request without ever including secrets or raw document content.
func formatOOBPrompt(profileName string, hashes [][]byte, description string, mode OOBApprovalMode) string {
	var b strings.Builder
	if len(hashes) == 1 {
		b.WriteString("Richiesta firma remota (1 impronta)\n")
	} else {
		b.WriteString("Richiesta firma remota (")
		b.WriteString(itoaSimple(len(hashes)))
		b.WriteString(" impronte)\n")
	}
	b.WriteString("Profilo: ")
	b.WriteString(sanitizeNotificationText(profileName, 64))
	if desc := sanitizeNotificationText(description, 200); desc != "" {
		b.WriteString("\nDescrizione: ")
		b.WriteString(desc)
	}
	b.WriteString("\nSHA-256: ")
	shown := len(hashes)
	if shown > 3 {
		shown = 3
	}
	for i := 0; i < shown; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(shortHashFingerprint(hashes[i]))
	}
	if len(hashes) > shown {
		b.WriteString(" (+")
		b.WriteString(itoaSimple(len(hashes) - shown))
		b.WriteString(" altre)")
	}
	if mode == OOBModeReply {
		b.WriteString("\nRispondi con il codice OTP Aruba (6 o 8 cifre) per autorizzare.")
	} else {
		b.WriteString("\nTocca Approva o Rifiuta per autorizzare la firma.")
	}
	return b.String()
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}

type oauthTokenEntry struct {
	expiresAt    time.Time
	scopedCredID string
	passkeyID    string
}

type oauthAuthCodeEntry struct {
	clientID      string
	redirectURI   string
	codeChallenge string
	scopedCredID  string
	passkeyID     string
	scope         string
	expiresAt     time.Time
	consumed      bool
}

type oauthRefreshEntry struct {
	clientID     string
	scopedCredID string
	passkeyID    string
	scope        string
	expiresAt    time.Time
}

// authTokenStore holds the static/generated Bearer token (also acting as OAuth2
// client_secret) and dynamically issued OAuth2 tokens, PKCE auth codes, and
// rotating refresh tokens.
type authTokenStore struct {
	staticToken   string
	clientID      string
	now           func() time.Time
	mu            sync.Mutex
	oauthTokens   map[[32]byte]oauthTokenEntry
	authCodes     map[[32]byte]*oauthAuthCodeEntry
	refreshTokens map[[32]byte]*oauthRefreshEntry
}

func newAuthTokenStore(staticToken, clientID string, now func() time.Time) *authTokenStore {
	if clientID == "" {
		clientID = cscDefaultOAuthClientID
	}
	if now == nil {
		now = time.Now
	}
	return &authTokenStore{
		staticToken:   staticToken,
		clientID:      clientID,
		now:           now,
		oauthTokens:   map[[32]byte]oauthTokenEntry{},
		authCodes:     map[[32]byte]*oauthAuthCodeEntry{},
		refreshTokens: map[[32]byte]*oauthRefreshEntry{},
	}
}

func (a *authTokenStore) validateBearer(token string) (scopedCredID, passkeyID string, ok bool) {
	if token == "" {
		return "", "", false
	}
	if a.staticToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.staticToken)) == 1 {
		return "", "", true
	}
	key := sha256.Sum256([]byte(token))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, found := a.oauthTokens[key]
	if !found {
		return "", "", false
	}
	if !now.Before(entry.expiresAt) {
		delete(a.oauthTokens, key)
		return "", "", false
	}
	return entry.scopedCredID, entry.passkeyID, true
}

func (a *authTokenStore) validateClient(clientID, clientSecret string) bool {
	if a.staticToken == "" || clientID == "" || clientSecret == "" {
		return false
	}
	okID := subtle.ConstantTimeCompare([]byte(clientID), []byte(a.clientID)) == 1
	okSec := subtle.ConstantTimeCompare([]byte(clientSecret), []byte(a.staticToken)) == 1
	return okID && okSec
}

func (a *authTokenStore) issueOAuthToken(ttl time.Duration, scopedCredID string) (string, int, error) {
	return a.issueOAuthTokenWithPasskey(ttl, scopedCredID, "")
}

func (a *authTokenStore) issueOAuthTokenWithPasskey(ttl time.Duration, scopedCredID, passkeyID string) (string, int, error) {
	tok, err := randomSecretToken()
	if err != nil {
		return "", 0, err
	}
	key := sha256.Sum256([]byte(tok))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, e := range a.oauthTokens {
		if !now.Before(e.expiresAt) {
			delete(a.oauthTokens, k)
		}
	}
	a.oauthTokens[key] = oauthTokenEntry{expiresAt: now.Add(ttl), scopedCredID: scopedCredID, passkeyID: passkeyID}
	return tok, int(ttl.Seconds()), nil
}

func (a *authTokenStore) issueAuthCode(clientID, redirectURI, codeChallenge, scopedCredID, passkeyID, scope string) (string, error) {
	code, err := randomSecretToken()
	if err != nil {
		return "", err
	}
	if scope == "" {
		scope = "service"
	}
	key := sha256.Sum256([]byte(code))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, e := range a.authCodes {
		if e.consumed || !now.Before(e.expiresAt) {
			delete(a.authCodes, k)
		}
	}
	if len(a.authCodes) >= cscMaxPendingAuthCodes {
		return "", errors.New("troppe richieste OAuth2 in corso")
	}
	a.authCodes[key] = &oauthAuthCodeEntry{
		clientID:      clientID,
		redirectURI:   redirectURI,
		codeChallenge: codeChallenge,
		scopedCredID:  scopedCredID,
		passkeyID:     passkeyID,
		scope:         scope,
		expiresAt:     now.Add(cscOAuthAuthCodeTTL),
	}
	return code, nil
}

func (a *authTokenStore) consumeAuthCode(code, clientID, redirectURI, codeVerifier string) (scopedCredID, passkeyID, scope string, err error) {
	if code == "" || clientID == "" || redirectURI == "" {
		return "", "", "", errors.New("parametri authorization_code mancanti")
	}
	if !isValidPKCEChars(codeVerifier) {
		return "", "", "", errors.New("code_verifier PKCE non valido")
	}
	key := sha256.Sum256([]byte(code))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.authCodes[key]
	if !ok || entry.consumed {
		return "", "", "", errors.New("authorization code non valido o già usato")
	}
	entry.consumed = true
	delete(a.authCodes, key)
	if !now.Before(entry.expiresAt) {
		return "", "", "", errors.New("authorization code scaduto")
	}
	if subtle.ConstantTimeCompare([]byte(entry.clientID), []byte(clientID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(entry.redirectURI), []byte(redirectURI)) != 1 {
		return "", "", "", errors.New("client_id o redirect_uri non corrispondente")
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(computed), []byte(entry.codeChallenge)) != 1 {
		return "", "", "", errors.New("verifica PKCE S256 fallita")
	}
	return entry.scopedCredID, entry.passkeyID, entry.scope, nil
}

func (a *authTokenStore) issueRefreshToken(clientID, scopedCredID, passkeyID, scope string, ttl time.Duration) (string, error) {
	tok, err := randomSecretToken()
	if err != nil {
		return "", err
	}
	if scope == "" {
		scope = "service"
	}
	key := sha256.Sum256([]byte(tok))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, e := range a.refreshTokens {
		if !now.Before(e.expiresAt) {
			delete(a.refreshTokens, k)
		}
	}
	a.refreshTokens[key] = &oauthRefreshEntry{
		clientID:     clientID,
		scopedCredID: scopedCredID,
		passkeyID:    passkeyID,
		scope:        scope,
		expiresAt:    now.Add(ttl),
	}
	return tok, nil
}

func (a *authTokenStore) rotateRefreshToken(rawToken, clientID string, ttl time.Duration) (newRefresh, scopedCredID, passkeyID, scope string, ok bool) {
	if rawToken == "" || clientID == "" {
		return "", "", "", "", false
	}
	key := sha256.Sum256([]byte(rawToken))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, found := a.refreshTokens[key]
	if !found {
		return "", "", "", "", false
	}
	delete(a.refreshTokens, key)
	if !now.Before(entry.expiresAt) {
		return "", "", "", "", false
	}
	if subtle.ConstantTimeCompare([]byte(entry.clientID), []byte(clientID)) != 1 {
		return "", "", "", "", false
	}
	nextTok, err := randomSecretToken()
	if err != nil {
		return "", "", "", "", false
	}
	nextKey := sha256.Sum256([]byte(nextTok))
	a.refreshTokens[nextKey] = &oauthRefreshEntry{
		clientID:     entry.clientID,
		scopedCredID: entry.scopedCredID,
		passkeyID:    entry.passkeyID,
		scope:        entry.scope,
		expiresAt:    now.Add(ttl),
	}
	return nextTok, entry.scopedCredID, entry.passkeyID, entry.scope, true
}

// validateOAuthLoopbackRedirectURI enforces RFC 8252 §7.3 loopback-only HTTP
// redirect URIs with explicit numeric port (zero open-redirect risk).
func validateOAuthLoopbackRedirectURI(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("redirect_uri obbligatorio")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("redirect_uri deve essere un URL http:// su loopback senza credenziali o frammento")
	}
	host := u.Hostname()
	if !strings.EqualFold(host, "localhost") {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("redirect_uri consentito solo su 127.0.0.1, ::1 o localhost")
		}
	}
	portStr := u.Port()
	if portStr == "" {
		return nil, errors.New("redirect_uri deve specificare una porta esplicita")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("porta redirect_uri non valida")
	}
	if u.Path == "" {
		u.Path = "/"
	} else if !strings.HasPrefix(u.Path, "/") {
		return nil, errors.New("percorso redirect_uri non valido")
	}
	return u, nil
}

func isValidPKCEChars(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
			return false
		}
	}
	return true
}

func validatePKCEChallenge(method, challenge string) error {
	if method != "S256" {
		return errors.New("code_challenge_method deve essere S256")
	}
	if len(challenge) < 43 || len(challenge) > 128 {
		return errors.New("code_challenge PKCE non valido")
	}
	for i := 0; i < len(challenge); i++ {
		c := challenge[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return errors.New("code_challenge PKCE contiene caratteri non validi")
		}
	}
	return nil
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
