package app

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	webAuthnChallengeTTL = 2 * time.Minute
	signerSessionTTL     = 15 * time.Minute
	coseAlgES256         = -7
	coseAlgRS256         = -257
)

type webAuthnChallenge struct {
	Challenge    string
	TargetCredID string // optional; empty for discoverable Passkey login
	ExpiresAt    time.Time
}

type signerSession struct {
	CredentialID string
	ExpiresAt    time.Time
}

type signerAuthStore struct {
	mu         sync.Mutex
	challenges map[[32]byte]*webAuthnChallenge
	sessions   map[[32]byte]*signerSession
	now        func() time.Time
}

func newSignerAuthStore(now func() time.Time) *signerAuthStore {
	if now == nil {
		now = time.Now
	}
	return &signerAuthStore{
		challenges: map[[32]byte]*webAuthnChallenge{},
		sessions:   map[[32]byte]*signerSession{},
		now:        now,
	}
}

func (s *signerAuthStore) newChallenge(targetCredID string) (string, error) {
	ch, err := randomSecretToken()
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(ch))
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.challenges {
		if !now.Before(c.ExpiresAt) {
			delete(s.challenges, k)
		}
	}
	s.challenges[key] = &webAuthnChallenge{
		Challenge:    ch,
		TargetCredID: targetCredID,
		ExpiresAt:    now.Add(webAuthnChallengeTTL),
	}
	return ch, nil
}

func (s *signerAuthStore) consumeChallenge(ch string) (*webAuthnChallenge, bool) {
	if ch == "" {
		return nil, false
	}
	key := sha256.Sum256([]byte(ch))
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.challenges[key]
	if !ok {
		return nil, false
	}
	delete(s.challenges, key)
	if !now.Before(c.ExpiresAt) {
		return nil, false
	}
	return c, true
}

func (s *signerAuthStore) issueSession(credID string) (string, int, error) {
	tok, err := randomSecretToken()
	if err != nil {
		return "", 0, err
	}
	key := sha256.Sum256([]byte(tok))
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	for k, sess := range s.sessions {
		if !now.Before(sess.ExpiresAt) {
			delete(s.sessions, k)
		}
	}
	s.sessions[key] = &signerSession{
		CredentialID: credID,
		ExpiresAt:    now.Add(signerSessionTTL),
	}
	return tok, int(signerSessionTTL.Seconds()), nil
}

func (s *signerAuthStore) validateSession(tok string) (string, bool) {
	if tok == "" {
		return "", false
	}
	key := sha256.Sum256([]byte(tok))
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[key]
	if !ok {
		return "", false
	}
	if !now.Before(sess.ExpiresAt) {
		delete(s.sessions, key)
		return "", false
	}
	return sess.CredentialID, true
}

func (s *signerAuthStore) revokeSession(tok string) {
	if tok == "" {
		return
	}
	key := sha256.Sum256([]byte(tok))
	s.mu.Lock()
	delete(s.sessions, key)
	s.mu.Unlock()
}

type webAuthnClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// verifyWebAuthnAssertion verifies a WebAuthn navigator.credentials.get()
// assertion cryptographically against the stored SPKI public key (ES256 P-256
// or RS256 RSA), checking origin, rpIdHash, UP+UV flags, and single-use challenge.
func verifyWebAuthnAssertion(expectedOrigin, expectedChallenge string, spkiDER []byte, clientDataB64u, authDataB64u, sigB64u string) error {
	pub, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return errors.New("chiave pubblica passkey non valida")
	}
	clientDataJSON, err := base64.RawURLEncoding.DecodeString(clientDataB64u)
	if err != nil {
		return errors.New("clientDataJSON non valido")
	}
	var cd webAuthnClientData
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return errors.New("clientDataJSON malformato")
	}
	if cd.Type != "webauthn.get" {
		return errors.New("tipo operazione WebAuthn non valido")
	}
	if cd.Challenge != expectedChallenge {
		return errors.New("challenge WebAuthn non corrispondente")
	}
	u, err := url.Parse(strings.TrimSpace(expectedOrigin))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return errors.New("rpId server non valido")
	}
	wantOrigin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	gotOriginURL, err := url.Parse(strings.TrimSpace(cd.Origin))
	if err != nil || gotOriginURL.Scheme == "" || gotOriginURL.Host == "" {
		return errors.New("origine WebAuthn non valida")
	}
	gotOrigin := strings.ToLower(gotOriginURL.Scheme) + "://" + strings.ToLower(gotOriginURL.Host)
	if gotOrigin != wantOrigin {
		return errors.New("origine WebAuthn non corrispondente")
	}

	authData, err := base64.RawURLEncoding.DecodeString(authDataB64u)
	if err != nil || len(authData) < 37 {
		return errors.New("authenticatorData non valido")
	}
	wantRPIDHash := sha256.Sum256([]byte(u.Hostname()))
	if !bytes.Equal(authData[:32], wantRPIDHash[:]) {
		return errors.New("rpIdHash WebAuthn non corrispondente")
	}
	// Require User Present (bit 0) and User Verified (bit 2).
	if authData[32]&0x05 != 0x05 {
		return errors.New("verifica biometrica/PIN utente richiesta (UV)")
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigB64u)
	if err != nil || len(sig) == 0 {
		return errors.New("firma WebAuthn mancante")
	}

	clientHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, 0, len(authData)+len(clientHash))
	signed = append(signed, authData...)
	signed = append(signed, clientHash[:]...)
	digest := sha256.Sum256(signed)

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return errors.New("firma Passkey ECDSA non valida")
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("firma Passkey RSA non valida")
		}
		return nil
	default:
		return errors.New("algoritmo chiave pubblica Passkey non supportato")
	}
}

// extractPasskeySPKI extracts and validates an SPKI DER public key from either
// direct getPublicKey() SPKI bytes or a WebAuthn attestationObject CBOR blob
// (needed as fallback for extensions that omit response.getPublicKey()).
func extractPasskeySPKI(spkiB64u, attestationObjB64u string) (spkiDER []byte, alg int, err error) {
	if spkiB64u != "" {
		der, err := base64.RawURLEncoding.DecodeString(spkiB64u)
		if err == nil {
			if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
				switch pub.(type) {
				case *ecdsa.PublicKey:
					return der, coseAlgES256, nil
				case *rsa.PublicKey:
					return der, coseAlgRS256, nil
				}
			}
		}
	}
	if attestationObjB64u == "" {
		return nil, 0, nil
	}
	attBytes, err := base64.RawURLEncoding.DecodeString(attestationObjB64u)
	if err != nil {
		return nil, 0, errors.New("attestationObject non valido")
	}
	return parseSPKIFromAttestationObject(attBytes)
}

// parseSPKIFromAttestationObject decodes the minimal CBOR structure of a
// WebAuthn attestationObject ({fmt, authData, attStmt}) and extracts the COSE
// ES256 (P-256) or RS256 public key into standard PKIX SPKI DER.
func parseSPKIFromAttestationObject(data []byte) ([]byte, int, error) {
	val, _, err := decodeCBOR(data, 0, 0)
	if err != nil {
		return nil, 0, errors.New("CBOR attestationObject non valido")
	}
	top, ok := val.(map[any]any)
	if !ok {
		return nil, 0, errors.New("attestationObject non è una mappa CBOR")
	}
	authData, ok := top["authData"].([]byte)
	if !ok || len(authData) < 55 {
		return nil, 0, errors.New("authData mancante in attestationObject")
	}
	// Bit 6 (0x40) = Attested Credential Data included.
	if authData[32]&0x40 == 0 {
		return nil, 0, errors.New("attestedCredentialData assente in authData")
	}
	// 32 (rpIdHash) + 1 (flags) + 4 (signCount) + 16 (aaguid) = 53
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	coseStart := 55 + credIDLen
	if coseStart >= len(authData) {
		return nil, 0, errors.New("COSE public key troncata in authData")
	}
	coseVal, _, err := decodeCBOR(authData, coseStart, 0)
	if err != nil {
		return nil, 0, errors.New("COSE public key non decodificabile")
	}
	coseMap, ok := coseVal.(map[any]any)
	if !ok {
		return nil, 0, errors.New("COSE public key non valida")
	}
	kty, _ := coseMap[int64(1)].(int64)
	alg, _ := coseMap[int64(3)].(int64)

	switch {
	case kty == 2 && alg == coseAlgES256: // EC2, ES256
		crv, _ := coseMap[int64(-1)].(int64)
		xBytes, okX := coseMap[int64(-2)].([]byte)
		yBytes, okY := coseMap[int64(-3)].([]byte)
		if crv != 1 || !okX || !okY || len(xBytes) != 32 || len(yBytes) != 32 {
			return nil, 0, errors.New("chiave COSE EC2 P-256 non valida")
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return nil, 0, errors.New("punto P-256 non valido")
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, 0, err
		}
		return der, coseAlgES256, nil

	case kty == 3 && alg == coseAlgRS256: // RSA, RS256
		nBytes, okN := coseMap[int64(-1)].([]byte)
		eBytes, okE := coseMap[int64(-2)].([]byte)
		if !okN || !okE || len(nBytes) < 128 || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, 0, errors.New("chiave COSE RSA non valida")
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e < 3 {
			return nil, 0, errors.New("esponente RSA non valido")
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: e,
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, 0, err
		}
		return der, coseAlgRS256, nil

	default:
		return nil, 0, errors.New("algoritmo COSE Passkey non supportato (usare ES256 o RS256)")
	}
}

// decodeCBOR decodes the strict CBOR subset used in WebAuthn attestationObject
// and COSE keys (unsigned/negative ints, byte/text strings, arrays, maps, bool/null).
func decodeCBOR(b []byte, pos, depth int) (any, int, error) {
	if depth > 16 || pos >= len(b) {
		return nil, pos, errors.New("cbor bounds")
	}
	ib := b[pos]
	pos++
	major := ib >> 5
	ai := ib & 0x1f

	readUint := func() (uint64, error) {
		switch {
		case ai < 24:
			return uint64(ai), nil
		case ai == 24:
			if pos+1 > len(b) {
				return 0, errors.New("eof")
			}
			v := uint64(b[pos])
			pos++
			return v, nil
		case ai == 25:
			if pos+2 > len(b) {
				return 0, errors.New("eof")
			}
			v := uint64(binary.BigEndian.Uint16(b[pos : pos+2]))
			pos += 2
			return v, nil
		case ai == 26:
			if pos+4 > len(b) {
				return 0, errors.New("eof")
			}
			v := uint64(binary.BigEndian.Uint32(b[pos : pos+4]))
			pos += 4
			return v, nil
		case ai == 27:
			if pos+8 > len(b) {
				return 0, errors.New("eof")
			}
			v := binary.BigEndian.Uint64(b[pos : pos+8])
			pos += 8
			return v, nil
		default:
			return 0, errors.New("unsupported cbor length")
		}
	}

	switch major {
	case 0: // unsigned int
		v, err := readUint()
		return int64(v), pos, err
	case 1: // negative int (-1 - v)
		v, err := readUint()
		return -1 - int64(v), pos, err
	case 2: // byte string
		n, err := readUint()
		if err != nil || n > uint64(len(b)-pos) {
			return nil, pos, errors.New("eof")
		}
		out := append([]byte(nil), b[pos:pos+int(n)]...)
		return out, pos + int(n), nil
	case 3: // text string
		n, err := readUint()
		if err != nil || n > uint64(len(b)-pos) {
			return nil, pos, errors.New("eof")
		}
		out := string(b[pos : pos+int(n)])
		return out, pos + int(n), nil
	case 4: // array
		n, err := readUint()
		if err != nil || n > 1024 {
			return nil, pos, errors.New("array too big")
		}
		arr := make([]any, 0, int(n))
		for i := 0; i < int(n); i++ {
			item, next, err := decodeCBOR(b, pos, depth+1)
			if err != nil {
				return nil, next, err
			}
			arr = append(arr, item)
			pos = next
		}
		return arr, pos, nil
	case 5: // map
		n, err := readUint()
		if err != nil || n > 1024 {
			return nil, pos, errors.New("map too big")
		}
		m := make(map[any]any, int(n))
		for i := 0; i < int(n); i++ {
			k, next, err := decodeCBOR(b, pos, depth+1)
			if err != nil {
				return nil, next, err
			}
			v, next, err := decodeCBOR(b, next, depth+1)
			if err != nil {
				return nil, next, err
			}
			switch kv := k.(type) {
			case string, int64:
				m[kv] = v
			}
			pos = next
		}
		return m, pos, nil
	case 7: // simple/float
		switch ai {
		case 20:
			return false, pos, nil
		case 21:
			return true, pos, nil
		case 22, 23:
			return nil, pos, nil
		default:
			_, err := readUint()
			return nil, pos, err
		}
	default:
		return nil, pos, errors.New("unsupported cbor major")
	}
}
