package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	vaultFileName          = "vault.json"
	vaultEnvelopeVersion   = 1
	vaultDefaultInviteTTL  = 15 * time.Minute
	vaultMaxPasskeysPerUsr = 10
	vaultMaxTokensPerUsr   = 20

	PasskeyRoleSigner = "signer" // Owner: zero-knowledge PRF (Aruba password + TOTP), approves /oob/<tx>, manages /, can also OAuth2 login
	PasskeyRoleClient = "client" // Delegate/Client access: WebAuthn SPKI only (NO password, NO TOTP), OAuth2 Darkline login ONLY
)

// VaultPasskey stores ONLY public WebAuthn credential metadata (including the
// optional SPKI public key for Passkey login) and, for signer Passkeys, the
// client-side AES-256-GCM encrypted secret blob. Client (delegate) Passkeys
// carry NO PRF salt and NO encrypted secrets.
type VaultPasskey struct {
	ID                string    `json:"id"`
	Label             string    `json:"label"`
	Role              string    `json:"role,omitempty"`               // "" or "signer" (owner), "client" (delegate login-only)
	PRFSalt           string    `json:"prf_salt,omitempty"`
	EncryptedOTP      string    `json:"encrypted_otp,omitempty"`
	PublicKeySPKI     string    `json:"public_key_spki,omitempty"`    // base64url PKIX SPKI DER for Passkey login verification
	PublicKeyAlg      int       `json:"public_key_alg,omitempty"`     // COSE alg (-7 ES256, -257 RS256)
	AttestationObject string    `json:"attestation_object,omitempty"` // transient input only; never persisted on disk
	CreatedAt         time.Time `json:"created_at"`
}

// EffectiveRole returns the normalized role, preserving backward compatibility
// with existing vault records where Role is omitted (treated as signer).
func (pk VaultPasskey) EffectiveRole() string {
	if pk.Role == PasskeyRoleClient {
		return PasskeyRoleClient
	}
	return PasskeyRoleSigner
}

// CanSign reports whether this Passkey can approve signatures via WebAuthn PRF.
func (pk VaultPasskey) CanSign() bool {
	return pk.EffectiveRole() == PasskeyRoleSigner && pk.PRFSalt != "" && pk.EncryptedOTP != ""
}

// CanLoginPortal reports whether this Passkey may log into the owner portal (/).
func (pk VaultPasskey) CanLoginPortal() bool {
	return pk.EffectiveRole() == PasskeyRoleSigner && pk.PublicKeySPKI != ""
}

// CanLoginOAuth reports whether this Passkey may authorize OAuth2 PKCE logins.
func (pk VaultPasskey) CanLoginOAuth() bool {
	return pk.PublicKeySPKI != ""
}

// VaultToken stores a hashed per-user CSC Bearer / OAuth2 client_secret token
// scoped exclusively to that user's credentialID.
type VaultToken struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Hash      string    `json:"hash"` // hex(sha256(rawToken))
	CreatedAt time.Time `json:"created_at"`
}

// VaultUser represents one Aruba remote signer enrolled in the multi-user CSC
// bridge. Plaintext TOTP seeds are never stored here; when Passkey PRF is
// enrolled, ArubaPassword is also omitted (zero-knowledge at rest) and only
// the public X.509 certificate chain is cached for credentials/info.
type VaultUser struct {
	CredentialID      string         `json:"credential_id"`
	DisplayName       string         `json:"display_name,omitempty"`
	ArubaUsername     string         `json:"aruba_username"`
	ArubaPassword     string         `json:"aruba_password,omitempty"`
	ArubaDomain       string         `json:"aruba_domain"`
	ArubaEndpoint     string         `json:"aruba_endpoint"`
	ArubaCertificate  string         `json:"aruba_certificate,omitempty"`
	CachedCertID      string         `json:"cached_cert_id,omitempty"`
	CachedCertDER     string         `json:"cached_cert_der,omitempty"`
	CachedChainDER    []string       `json:"cached_chain_der,omitempty"`
	SidetoneToken     string         `json:"sidetone_token,omitempty"`
	SidetoneDeviceIDs []string       `json:"sidetone_device_ids,omitempty"`
	Passkeys          []VaultPasskey `json:"passkeys,omitempty"`
	Tokens            []VaultToken   `json:"tokens,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// VaultUserSummary is the redacted, secret-free view returned by admin APIs.
type VaultUserSummary struct {
	CredentialID          string               `json:"credential_id"`
	DisplayName           string               `json:"display_name,omitempty"`
	ArubaDomain           string               `json:"aruba_domain"`
	ArubaCertificate      string               `json:"aruba_certificate,omitempty"`
	HasCustomSidetone     bool                 `json:"has_custom_sidetone"`
	ZeroKnowledgePassword bool                 `json:"zero_knowledge_password"`
	SidetoneDeviceIDs     []string             `json:"sidetone_device_ids,omitempty"`
	Passkeys              []VaultPasskeyPublic `json:"passkeys"`
	Tokens                []VaultTokenPublic   `json:"tokens"`
	CreatedAt             time.Time            `json:"created_at"`
	UpdatedAt             time.Time            `json:"updated_at"`
}

type VaultPasskeyPublic struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Role      string    `json:"role"`
	CanLogin  bool      `json:"can_login"`
	CanSign   bool      `json:"can_sign"`
	CreatedAt time.Time `json:"created_at"`
}

type VaultTokenPublic struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
}

type vaultPayload struct {
	SchemaVersion int                   `json:"schema_version"`
	Users         map[string]*VaultUser `json:"users"`
}

type vaultDiskEnvelope struct {
	Version    int    `json:"version"`
	Salt       string `json:"salt"`       // base64url 32-byte salt
	Nonce      string `json:"nonce"`      // base64url 12-byte AES-GCM nonce
	Ciphertext string `json:"ciphertext"` // base64url AES-256-GCM ciphertext
}

// VaultInvite is an ephemeral, single-use enrollment invitation kept only in
// memory (never written to disk).
type VaultInvite struct {
	TokenHash    [32]byte
	TargetCredID string // empty = new user; non-empty = add passkey to existing user
	Kind         string // "" (new_user/add_passkey) or "add_client_passkey"
	Label        string
	ExpiresAt    time.Time
	Consumed     bool
}

// VaultStore manages multi-user CSC credentials encrypted at rest in
// <dir>/vault.json using AES-256-GCM with a key derived from the master secret.
type VaultStore struct {
	dir       string
	masterKey []byte
	now       func() time.Time

	mu      sync.RWMutex
	data    vaultPayload
	invites map[[32]byte]*VaultInvite
}

// NewVaultStore opens (or initializes) an AES-256-GCM encrypted vault in dir.
func NewVaultStore(dir, masterSecret string, now func() time.Time) (*VaultStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fail(2, "vault_dir", "directory vault mancante")
	}
	if len(strings.TrimSpace(masterSecret)) < 16 {
		return nil, fail(2, "vault_key", "chiave master del vault mancante o troppo corta (minimo 16 caratteri)")
	}
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fail(2, "vault_dir", "directory vault non scrivibile: "+dir)
	}
	vs := &VaultStore{
		dir:       dir,
		masterKey: []byte(strings.TrimSpace(masterSecret)),
		now:       now,
		data:      vaultPayload{SchemaVersion: 1, Users: map[string]*VaultUser{}},
		invites:   map[[32]byte]*VaultInvite{},
	}
	if err := vs.load(); err != nil {
		return nil, err
	}
	return vs, nil
}

func deriveVaultAEADKey(masterKey, salt []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte("aruba-sign-csc-vault-v1:"))
	mac.Write(masterKey)
	return mac.Sum(nil) // 32 bytes for AES-256-GCM
}

func (v *VaultStore) filePath() string {
	return filepath.Join(v.dir, vaultFileName)
}

func (v *VaultStore) load() error {
	raw, err := os.ReadFile(v.filePath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fail(2, "vault", "impossibile leggere il file del vault")
	}
	var env vaultDiskEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Version != vaultEnvelopeVersion {
		return fail(2, "vault", "formato del vault non valido o versione non supportata")
	}
	salt, err := base64.RawURLEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != 32 {
		return fail(2, "vault", "salt del vault non valido")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return fail(2, "vault", "nonce del vault non valido")
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return fail(2, "vault", "contenuto cifrato del vault non valido")
	}
	block, err := aes.NewCipher(deriveVaultAEADKey(v.masterKey, salt))
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	plain, err := aead.Open(nil, nonce, ct, []byte("aruba-sign-csc-vault-v1"))
	if err != nil {
		return fail(3, "vault", "impossibile decifrare il vault: verificare ARUBA_CSC_VAULT_KEY")
	}
	var payload vaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil || payload.SchemaVersion != 1 {
		return fail(2, "vault", "dati decifrati del vault non validi")
	}
	if payload.Users == nil {
		payload.Users = map[string]*VaultUser{}
	}
	v.data = payload
	return nil
}

func (v *VaultStore) saveLocked() error {
	plain, err := json.Marshal(v.data)
	if err != nil {
		return err
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	block, err := aes.NewCipher(deriveVaultAEADKey(v.masterKey, salt))
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ct := aead.Seal(nil, nonce, plain, []byte("aruba-sign-csc-vault-v1"))
	env := vaultDiskEnvelope{
		Version:    vaultEnvelopeVersion,
		Salt:       base64.RawURLEncoding.EncodeToString(salt),
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ct),
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(v.dir, ".vault-*.tmp")
	if err != nil {
		return fail(2, "vault", "impossibile creare file temporaneo vault")
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, v.filePath())
}

// ListSummaries returns redacted summaries of all enrolled users sorted by credentialID.
func (v *VaultStore) ListSummaries() []VaultUserSummary {
	v.mu.RLock()
	defer v.mu.RUnlock()
	names := make([]string, 0, len(v.data.Users))
	for id := range v.data.Users {
		names = append(names, id)
	}
	slices.Sort(names)
	out := make([]VaultUserSummary, 0, len(names))
	for _, id := range names {
		out = append(out, summarizeVaultUser(v.data.Users[id]))
	}
	return out
}

func summarizeVaultUser(u *VaultUser) VaultUserSummary {
	pks := make([]VaultPasskeyPublic, len(u.Passkeys))
	hasSigningPasskey := false
	for i, pk := range u.Passkeys {
		canSign := pk.CanSign()
		if canSign {
			hasSigningPasskey = true
		}
		pks[i] = VaultPasskeyPublic{
			ID:        pk.ID,
			Label:     pk.Label,
			Role:      pk.EffectiveRole(),
			CanLogin:  pk.PublicKeySPKI != "",
			CanSign:   canSign,
			CreatedAt: pk.CreatedAt,
		}
	}
	toks := make([]VaultTokenPublic, len(u.Tokens))
	for i, t := range u.Tokens {
		toks[i] = VaultTokenPublic{ID: t.ID, Label: t.Label, CreatedAt: t.CreatedAt}
	}
	return VaultUserSummary{
		CredentialID:          u.CredentialID,
		DisplayName:           u.DisplayName,
		ArubaDomain:           u.ArubaDomain,
		ArubaCertificate:      u.ArubaCertificate,
		HasCustomSidetone:     u.SidetoneToken != "",
		ZeroKnowledgePassword: u.ArubaPassword == "" && hasSigningPasskey,
		SidetoneDeviceIDs:     slices.Clone(u.SidetoneDeviceIDs),
		Passkeys:              pks,
		Tokens:                toks,
		CreatedAt:             u.CreatedAt,
		UpdatedAt:             u.UpdatedAt,
	}
}

// CredentialIDs returns sorted credentialIDs in the vault.
func (v *VaultStore) CredentialIDs() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]string, 0, len(v.data.Users))
	for id := range v.data.Users {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// GetUser returns a deep copy of the enrolled user record.
func (v *VaultStore) GetUser(credID string) (*VaultUser, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	u, ok := v.data.Users[credID]
	if !ok {
		return nil, false
	}
	cp := *u
	cp.CachedChainDER = slices.Clone(u.CachedChainDER)
	cp.SidetoneDeviceIDs = slices.Clone(u.SidetoneDeviceIDs)
	cp.Passkeys = slices.Clone(u.Passkeys)
	cp.Tokens = slices.Clone(u.Tokens)
	return &cp, true
}

// ValidateUserBearer checks whether rawToken matches any enrolled user's scoped
// CSC token (constant-time hash comparison) and returns that user's credentialID.
func (v *VaultStore) ValidateUserBearer(rawToken string) (string, bool) {
	if rawToken == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(rawToken))
	wantHex := hex.EncodeToString(sum[:])

	v.mu.RLock()
	defer v.mu.RUnlock()
	for credID, u := range v.data.Users {
		for _, t := range u.Tokens {
			if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(wantHex)) == 1 {
				return credID, true
			}
		}
	}
	return "", false
}

// ValidateOAuthClient checks client_credentials against enrolled user tokens.
// Accepts client_id equal to the user's credentialID or the default "aruba-sign".
func (v *VaultStore) ValidateOAuthClient(clientID, clientSecret, defaultClientID string) (string, bool) {
	credID, ok := v.ValidateUserBearer(clientSecret)
	if !ok {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(clientID), []byte(credID)) == 1 ||
		(defaultClientID != "" && subtle.ConstantTimeCompare([]byte(clientID), []byte(defaultClientID)) == 1) {
		return credID, true
	}
	return "", false
}

// CreateInvite creates a single-use, short-lived enrollment invite in memory.
func (v *VaultStore) CreateInvite(targetCredID, label string, ttl time.Duration) (string, time.Time, error) {
	return v.createInviteWithKind(targetCredID, "", label, ttl)
}

// CreateClientPasskeyInvite creates a single-use invite allowing a delegate or
// secondary device to register a login-only (client) Passkey for credID.
func (v *VaultStore) CreateClientPasskeyInvite(credID, label string, ttl time.Duration) (string, time.Time, error) {
	if strings.TrimSpace(credID) == "" {
		return "", time.Time{}, fail(2, "user", "firmatario mancante")
	}
	return v.createInviteWithKind(credID, "add_client_passkey", label, ttl)
}

func (v *VaultStore) createInviteWithKind(targetCredID, kind, label string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 || ttl > time.Hour {
		ttl = vaultDefaultInviteTTL
	}
	tok, err := randomSecretToken()
	if err != nil {
		return "", time.Time{}, err
	}
	h := sha256.Sum256([]byte(tok))
	now := v.now()
	exp := now.Add(ttl)

	v.mu.Lock()
	defer v.mu.Unlock()
	for k, inv := range v.invites {
		if inv.Consumed || !now.Before(inv.ExpiresAt) {
			delete(v.invites, k)
		}
	}
	if targetCredID != "" {
		if _, exists := v.data.Users[targetCredID]; !exists {
			return "", time.Time{}, fail(2, "user", "firmatario non trovato: "+targetCredID)
		}
	}
	v.invites[h] = &VaultInvite{
		TokenHash:    h,
		TargetCredID: targetCredID,
		Kind:         kind,
		Label:        strings.TrimSpace(label),
		ExpiresAt:    exp,
	}
	return tok, exp, nil
}

// PeekInvite returns non-secret metadata for an active invite without consuming it.
func (v *VaultStore) PeekInvite(token string) (*VaultInvite, bool) {
	if token == "" {
		return nil, false
	}
	h := sha256.Sum256([]byte(token))
	now := v.now()
	v.mu.RLock()
	defer v.mu.RUnlock()
	inv, ok := v.invites[h]
	if !ok || inv.Consumed || !now.Before(inv.ExpiresAt) {
		return nil, false
	}
	cp := *inv
	return &cp, true
}

// CompleteNewUserEnrollment atomically consumes the invite, saves the new user,
// and mints their initial scoped Darkline CSC Bearer token (returned once).
func (v *VaultStore) CompleteNewUserEnrollment(inviteToken string, u VaultUser, tokenLabel string) (string, VaultUserSummary, error) {
	if inviteToken == "" {
		return "", VaultUserSummary{}, errors.New("invito mancante")
	}
	u.CredentialID = strings.TrimSpace(u.CredentialID)
	if u.CredentialID == "" || strings.ContainsAny(u.CredentialID, "/\\\r\n ") {
		return "", VaultUserSummary{}, errors.New("credential_id non valido")
	}
	if strings.TrimSpace(u.ArubaUsername) == "" {
		return "", VaultUserSummary{}, errors.New("username Aruba obbligatorio")
	}
	if u.ArubaPassword == "" && len(u.Passkeys) == 0 {
		return "", VaultUserSummary{}, errors.New("password Aruba obbligatoria senza Passkey")
	}
	if u.ArubaDomain == "" {
		u.ArubaDomain = "firma"
	}
	if u.ArubaEndpoint == "" {
		u.ArubaEndpoint = DefaultEndpoint
	}
	rawTok, err := randomSecretToken()
	if err != nil {
		return "", VaultUserSummary{}, err
	}
	tokID, err := shortRandomID("tok_")
	if err != nil {
		return "", VaultUserSummary{}, err
	}
	tokHash := sha256.Sum256([]byte(rawTok))
	if strings.TrimSpace(tokenLabel) == "" {
		tokenLabel = "Darkline"
	}

	h := sha256.Sum256([]byte(inviteToken))
	now := v.now()

	v.mu.Lock()
	defer v.mu.Unlock()
	inv, ok := v.invites[h]
	if !ok || inv.Consumed || !now.Before(inv.ExpiresAt) {
		return "", VaultUserSummary{}, errors.New("invito non valido o scaduto")
	}
	if inv.TargetCredID != "" {
		return "", VaultUserSummary{}, errors.New("questo invito è riservato all'aggiunta di una Passkey per " + inv.TargetCredID)
	}
	if _, exists := v.data.Users[u.CredentialID]; exists {
		return "", VaultUserSummary{}, errors.New("firmatario già presente: " + u.CredentialID)
	}

	u.CreatedAt = now
	u.UpdatedAt = now
	for i := range u.Passkeys {
		u.Passkeys[i].CreatedAt = now
	}
	u.Tokens = []VaultToken{{
		ID:        tokID,
		Label:     strings.TrimSpace(tokenLabel),
		Hash:      hex.EncodeToString(tokHash[:]),
		CreatedAt: now,
	}}
	cp := u
	v.data.Users[u.CredentialID] = &cp
	if err := v.saveLocked(); err != nil {
		delete(v.data.Users, u.CredentialID)
		return "", VaultUserSummary{}, err
	}
	inv.Consumed = true
	delete(v.invites, h)
	return rawTok, summarizeVaultUser(&cp), nil
}

// CompleteAddPasskeyEnrollment atomically consumes a targeted invite and adds a
// Passkey (owner signer PRF or delegate client login-only) to an existing user.
func (v *VaultStore) CompleteAddPasskeyEnrollment(inviteToken string, pk VaultPasskey) (VaultUserSummary, error) {
	if inviteToken == "" || pk.ID == "" {
		return VaultUserSummary{}, errors.New("dati passkey o invito mancanti")
	}
	h := sha256.Sum256([]byte(inviteToken))
	now := v.now()

	v.mu.Lock()
	defer v.mu.Unlock()
	inv, ok := v.invites[h]
	if !ok || inv.Consumed || !now.Before(inv.ExpiresAt) {
		return VaultUserSummary{}, errors.New("invito non valido o scaduto")
	}
	if inv.TargetCredID == "" {
		return VaultUserSummary{}, errors.New("invito non associato a un firmatario esistente")
	}
	if inv.Kind == "add_client_passkey" {
		if pk.PublicKeySPKI == "" {
			return VaultUserSummary{}, errors.New("chiave pubblica passkey obbligatoria per l'accesso delegato")
		}
		pk.Role = PasskeyRoleClient
		pk.PRFSalt = ""
		pk.EncryptedOTP = ""
	} else {
		if pk.PRFSalt == "" || pk.EncryptedOTP == "" {
			return VaultUserSummary{}, errors.New("dati passkey PRF mancanti")
		}
		pk.Role = PasskeyRoleSigner
	}
	pk.AttestationObject = ""
	u, exists := v.data.Users[inv.TargetCredID]
	if !exists {
		return VaultUserSummary{}, errors.New("firmatario non trovato")
	}
	if len(u.Passkeys) >= vaultMaxPasskeysPerUsr {
		return VaultUserSummary{}, errors.New("numero massimo di passkey raggiunto per questo firmatario")
	}
	pk.CreatedAt = now
	if strings.TrimSpace(pk.Label) == "" {
		pk.Label = ternaryStr(pk.Role == PasskeyRoleClient, "Accesso Darkline", "Passkey")
	}
	prev := slices.Clone(u.Passkeys)
	u.Passkeys = append(u.Passkeys, pk)
	u.UpdatedAt = now
	if err := v.saveLocked(); err != nil {
		u.Passkeys = prev
		return VaultUserSummary{}, err
	}
	inv.Consumed = true
	delete(v.invites, h)
	return summarizeVaultUser(u), nil
}

// IssueUserToken mints an additional scoped Darkline Bearer token for a user.
func (v *VaultStore) IssueUserToken(credID, label string) (string, VaultTokenPublic, error) {
	rawTok, err := randomSecretToken()
	if err != nil {
		return "", VaultTokenPublic{}, err
	}
	tokID, err := shortRandomID("tok_")
	if err != nil {
		return "", VaultTokenPublic{}, err
	}
	tokHash := sha256.Sum256([]byte(rawTok))
	if strings.TrimSpace(label) == "" {
		label = "Darkline"
	}
	now := v.now()

	v.mu.Lock()
	defer v.mu.Unlock()
	u, ok := v.data.Users[credID]
	if !ok {
		return "", VaultTokenPublic{}, errors.New("firmatario non trovato")
	}
	if len(u.Tokens) >= vaultMaxTokensPerUsr {
		return "", VaultTokenPublic{}, errors.New("numero massimo di token raggiunto per questo firmatario")
	}
	prev := slices.Clone(u.Tokens)
	vt := VaultToken{
		ID:        tokID,
		Label:     strings.TrimSpace(label),
		Hash:      hex.EncodeToString(tokHash[:]),
		CreatedAt: now,
	}
	u.Tokens = append(u.Tokens, vt)
	u.UpdatedAt = now
	if err := v.saveLocked(); err != nil {
		u.Tokens = prev
		return "", VaultTokenPublic{}, err
	}
	return rawTok, VaultTokenPublic{ID: vt.ID, Label: vt.Label, CreatedAt: vt.CreatedAt}, nil
}

// RevokeUserToken removes a scoped CSC token by its public ID.
func (v *VaultStore) RevokeUserToken(credID, tokenID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	u, ok := v.data.Users[credID]
	if !ok {
		return errors.New("firmatario non trovato")
	}
	idx := -1
	for i, t := range u.Tokens {
		if t.ID == tokenID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("token non trovato")
	}
	prev := slices.Clone(u.Tokens)
	u.Tokens = append(u.Tokens[:idx], u.Tokens[idx+1:]...)
	u.UpdatedAt = v.now()
	if err := v.saveLocked(); err != nil {
		u.Tokens = prev
		return err
	}
	return nil
}

// RemovePasskey removes a Passkey from a user by credential ID.
func (v *VaultStore) RemovePasskey(credID, passkeyID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	u, ok := v.data.Users[credID]
	if !ok {
		return errors.New("firmatario non trovato")
	}
	idx := -1
	for i, pk := range u.Passkeys {
		if pk.ID == passkeyID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("passkey non trovata")
	}
	prev := slices.Clone(u.Passkeys)
	u.Passkeys = append(u.Passkeys[:idx], u.Passkeys[idx+1:]...)
	u.UpdatedAt = v.now()
	if err := v.saveLocked(); err != nil {
		u.Passkeys = prev
		return err
	}
	return nil
}

// FindUserByPasskeyID locates the enrolled user and matching Passkey record by
// WebAuthn credential ID (base64url).
func (v *VaultStore) FindUserByPasskeyID(passkeyID string) (*VaultUser, *VaultPasskey, bool) {
	if passkeyID == "" {
		return nil, nil, false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	for _, u := range v.data.Users {
		for i := range u.Passkeys {
			if u.Passkeys[i].ID == passkeyID {
				cpU := *u
				cpU.Passkeys = slices.Clone(u.Passkeys)
				cpU.Tokens = slices.Clone(u.Tokens)
				cpPK := u.Passkeys[i]
				return &cpU, &cpPK, true
			}
		}
	}
	return nil, nil, false
}

// HasPasskey reports whether credID exists and still holds passkeyID.
func (v *VaultStore) HasPasskey(credID, passkeyID string) bool {
	if credID == "" || passkeyID == "" {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	u, ok := v.data.Users[credID]
	if !ok {
		return false
	}
	for i := range u.Passkeys {
		if u.Passkeys[i].ID == passkeyID {
			return true
		}
	}
	return false
}

// AddPasskeyDirect adds a new Passkey to an authenticated signer's account
// (without needing an admin invite). Client (delegate) Passkeys never clear
// ArubaPassword and store no PRF secrets.
func (v *VaultStore) AddPasskeyDirect(credID string, pk VaultPasskey, clearPassword bool) (VaultUserSummary, error) {
	if pk.ID == "" {
		return VaultUserSummary{}, errors.New("ID passkey mancante")
	}
	if pk.EffectiveRole() == PasskeyRoleClient {
		if pk.PublicKeySPKI == "" {
			return VaultUserSummary{}, errors.New("chiave pubblica passkey obbligatoria per l'accesso client")
		}
		pk.Role = PasskeyRoleClient
		pk.PRFSalt = ""
		pk.EncryptedOTP = ""
		clearPassword = false
	} else {
		pk.Role = PasskeyRoleSigner
	}
	pk.AttestationObject = ""

	v.mu.Lock()
	defer v.mu.Unlock()
	u, exists := v.data.Users[credID]
	if !exists {
		return VaultUserSummary{}, errors.New("firmatario non trovato")
	}
	if len(u.Passkeys) >= vaultMaxPasskeysPerUsr {
		return VaultUserSummary{}, errors.New("numero massimo di passkey raggiunto per questo firmatario")
	}
	pk.CreatedAt = v.now()
	if strings.TrimSpace(pk.Label) == "" {
		pk.Label = ternaryStr(pk.Role == PasskeyRoleClient, "Accesso Darkline", "Passkey")
	}
	prevPKs := slices.Clone(u.Passkeys)
	prevPW := u.ArubaPassword
	u.Passkeys = append(u.Passkeys, pk)
	if clearPassword {
		u.ArubaPassword = ""
	}
	u.UpdatedAt = v.now()
	if err := v.saveLocked(); err != nil {
		u.Passkeys = prevPKs
		u.ArubaPassword = prevPW
		return VaultUserSummary{}, err
	}
	return summarizeVaultUser(u), nil
}

// UpdateUserSidetone updates a signer's Sidetone webhook token and/or device IDs.
func (v *VaultStore) UpdateUserSidetone(credID, token string, deviceIDs []string, clearToken bool) (VaultUserSummary, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	u, exists := v.data.Users[credID]
	if !exists {
		return VaultUserSummary{}, errors.New("firmatario non trovato")
	}
	prevTok := u.SidetoneToken
	prevDevs := slices.Clone(u.SidetoneDeviceIDs)
	if clearToken {
		u.SidetoneToken = ""
	} else if token != "" {
		u.SidetoneToken = token
	}
	if deviceIDs != nil {
		u.SidetoneDeviceIDs = slices.Clone(deviceIDs)
	}
	u.UpdatedAt = v.now()
	if err := v.saveLocked(); err != nil {
		u.SidetoneToken = prevTok
		u.SidetoneDeviceIDs = prevDevs
		return VaultUserSummary{}, err
	}
	return summarizeVaultUser(u), nil
}

// DeleteUser removes a user and all their tokens/passkeys from the vault.
func (v *VaultStore) DeleteUser(credID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	u, ok := v.data.Users[credID]
	if !ok {
		return errors.New("firmatario non trovato")
	}
	delete(v.data.Users, credID)
	if err := v.saveLocked(); err != nil {
		v.data.Users[credID] = u
		return err
	}
	return nil
}

func shortRandomID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
