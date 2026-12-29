package app

import (
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	cscWebCSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

func setWebSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", cscWebCSP)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeWebHTML(w http.ResponseWriter, status int, html string) {
	setWebSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(html))
}

func (s *CSCServer) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setWebSecurityHeaders(w)
		if s.cfg.AdminToken == "" || s.cfg.Vault == nil {
			writeCSCError(w, http.StatusNotFound, "not_found", "amministrazione vault non attiva")
			return
		}
		auth := r.Header.Get("Authorization")
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") ||
			subtle.ConstantTimeCompare([]byte(strings.TrimSpace(parts[1])), []byte(s.cfg.AdminToken)) != 1 {
			writeCSCError(w, http.StatusUnauthorized, "invalid_token", "token amministratore non valido")
			return
		}
		next(w, r)
	}
}

func (s *CSCServer) handleWebJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	setWebSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(cscWebAppJS))
	}
}

// --- OOB Passkey / Manual OTP approval routes (/oob/...) ---

func (s *CSCServer) handleOOBRoutes(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/oob/")
	if path == "app.js" {
		s.handleWebJS(w, r)
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	txToken := parts[0]

	if len(parts) == 1 && r.Method == http.MethodGet {
		writeWebHTML(w, http.StatusOK, cscOOBHTML)
		return
	}
	if len(parts) == 2 && parts[1] == "data" && r.Method == http.MethodGet {
		s.handleOOBData(w, r, txToken)
		return
	}
	if len(parts) == 2 && parts[1] == "approve" && r.Method == http.MethodPost {
		s.handleOOBApprove(w, r, txToken)
		return
	}
	if len(parts) == 2 && parts[1] == "deny" && r.Method == http.MethodPost {
		s.handleOOBDeny(w, r, txToken)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (s *CSCServer) handleOOBData(w http.ResponseWriter, _ *http.Request, txToken string) {
	setWebSecurityHeaders(w)
	info, ok := s.handles.peekByTx(txToken)
	if !ok {
		writeCSCError(w, http.StatusNotFound, "not_found", "richiesta non trovata, scaduta o già completata")
		return
	}
	shortHashes := make([]string, len(info.Hashes))
	for i, h := range info.Hashes {
		shortHashes[i] = shortHashFingerprint(h)
	}
	var passkeys []VaultPasskey
	displayName := info.CredentialID
	needsPassword := false
	if s.cfg.Vault != nil {
		if u, found := s.cfg.Vault.GetUser(info.CredentialID); found {
			for _, pk := range u.Passkeys {
				if pk.CanSign() {
					passkeys = append(passkeys, pk)
				}
			}
			needsPassword = u.ArubaPassword == ""
			if u.DisplayName != "" {
				displayName = u.DisplayName
			}
		}
	}
	if passkeys == nil {
		passkeys = []VaultPasskey{}
	}
	writeCSCJSON(w, http.StatusOK, map[string]any{
		"credential_id":  info.CredentialID,
		"display_name":   displayName,
		"num_signatures": info.NumSignatures,
		"short_hashes":   shortHashes,
		"description":    info.Description,
		"expires_at":     info.ExpiresAt.UTC().Format(time.RFC3339),
		"status":         string(info.Status),
		"needs_password": needsPassword,
		"passkeys":       passkeys,
	})
}

func (s *CSCServer) handleOOBApprove(w http.ResponseWriter, r *http.Request, txToken string) {
	setWebSecurityHeaders(w)
	var req struct {
		OTP      string `json:"otp"`
		Password string `json:"password,omitempty"`
	}
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	otp, valid := normalizeOOBReplyOTP(req.OTP)
	if !valid {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "codice OTP non valido: attese 6 o 8 cifre numeriche")
		return
	}
	eventID, credID, ok := s.handles.approveByTx(txToken, otp, req.Password)
	if !ok {
		writeCSCError(w, http.StatusGone, "invalid_request", "richiesta non più pendente o scaduta")
		return
	}
	if eventID != "" {
		s.cancelOOBForCredentialAsync(credID, eventID)
	}
	writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *CSCServer) handleOOBDeny(w http.ResponseWriter, _ *http.Request, txToken string) {
	setWebSecurityHeaders(w)
	eventID, credID, ok := s.handles.denyByTx(txToken)
	if !ok {
		writeCSCError(w, http.StatusGone, "invalid_request", "richiesta non più pendente o scaduta")
		return
	}
	if eventID != "" {
		s.cancelOOBForCredentialAsync(credID, eventID)
	}
	writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Self-service Enrollment routes (/enroll/...) ---

func (s *CSCServer) handleEnrollRoutes(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Vault == nil {
		http.NotFound(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/enroll/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	inviteToken := parts[0]

	if len(parts) == 1 && r.Method == http.MethodGet {
		writeWebHTML(w, http.StatusOK, cscEnrollHTML)
		return
	}
	if len(parts) == 2 && parts[1] == "info" && r.Method == http.MethodGet {
		setWebSecurityHeaders(w)
		inv, ok := s.cfg.Vault.PeekInvite(inviteToken)
		if !ok {
			writeCSCError(w, http.StatusNotFound, "not_found", "invito non valido, già usato o scaduto")
			return
		}
		mode := "new_user"
		if inv.Kind == "add_client_passkey" {
			mode = "add_client_passkey"
		} else if inv.TargetCredID != "" {
			mode = "add_passkey"
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"mode":                 mode,
			"target_credential_id": inv.TargetCredID,
			"label":                inv.Label,
			"expires_at":           inv.ExpiresAt.UTC().Format(time.RFC3339),
			"public_url":           s.cfg.BaseURL,
		})
		return
	}
	if len(parts) == 2 && parts[1] == "complete" && r.Method == http.MethodPost {
		s.handleEnrollComplete(w, r, inviteToken)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (s *CSCServer) handleEnrollComplete(w http.ResponseWriter, r *http.Request, inviteToken string) {
	setWebSecurityHeaders(w)
	inv, ok := s.cfg.Vault.PeekInvite(inviteToken)
	if !ok {
		writeCSCError(w, http.StatusNotFound, "not_found", "invito non valido, già usato o scaduto")
		return
	}

	var req struct {
		CredentialID      string        `json:"credential_id"`
		DisplayName       string        `json:"display_name"`
		ArubaUsername     string        `json:"aruba_username"`
		ArubaPassword     string        `json:"aruba_password"`
		ArubaDomain       string        `json:"aruba_domain"`
		ArubaEndpoint     string        `json:"aruba_endpoint"`
		ArubaCertificate  string        `json:"aruba_certificate"`
		SidetoneToken     string        `json:"sidetone_token"`
		SidetoneDeviceIDs []string      `json:"sidetone_device_ids"`
		TokenLabel        string        `json:"token_label"`
		Passkey           *VaultPasskey `json:"passkey"`
	}
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Force Passkey role from invite kind so a client invite can never create
	// a signer Passkey (or vice versa), then validate & extract SPKI.
	if req.Passkey != nil {
		if inv.Kind == "add_client_passkey" {
			req.Passkey.Role = PasskeyRoleClient
		} else {
			req.Passkey.Role = PasskeyRoleSigner
		}
		if err := normalizeVaultPasskeyInput(req.Passkey); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}

	if inv.TargetCredID != "" {
		if req.Passkey == nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "dati passkey obbligatori")
			return
		}
		summary, err := s.cfg.Vault.CompleteAddPasskeyEnrollment(inviteToken, *req.Passkey)
		if err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		mode := ternaryStr(inv.Kind == "add_client_passkey", "add_client_passkey", "add_passkey")
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"mode":          mode,
			"user":          summary,
			"csc_url":       s.cfg.BaseURL,
			"credential_id": summary.CredentialID,
		})
		return
	}

	credID := strings.TrimSpace(req.CredentialID)
	if credID == "" {
		credID = strings.TrimSpace(req.ArubaUsername)
	}
	endpoint := strings.TrimSpace(req.ArubaEndpoint)
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	domain := strings.TrimSpace(req.ArubaDomain)
	if domain == "" {
		domain = "firma"
	}
	stToken := strings.TrimSpace(req.SidetoneToken)
	if stToken != "" {
		if _, err := NewSidetoneClient(SidetoneConfig{
			BaseURL:   s.cfg.SidetoneBaseURL,
			Token:     stToken,
			Mode:      OOBModeReply,
			DeviceIDs: req.SidetoneDeviceIDs,
		}); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", safeError(err))
			return
		}
	}

	// Verify Aruba credentials against listCert once at enrollment time, cache
	// the public X.509 certificate + AIA chain, and when Passkey PRF is used,
	// DISCARD ArubaPassword immediately so neither password nor TOTP seed is
	// ever persisted on the server (100% zero-knowledge at rest).
	client, err := s.cli.soap(endpoint)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", safeError(err))
		return
	}
	creds := Credentials{
		User:     strings.TrimSpace(req.ArubaUsername),
		Password: req.ArubaPassword,
		Domain:   domain,
	}
	cert, err := client.Certificate(r.Context(), creds, strings.TrimSpace(req.ArubaCertificate))
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "verifica credenziali Aruba fallita: "+safeError(err))
		return
	}
	pool := []*x509.Certificate{cert.Cert}
	chain := issuerChain(r.Context(), cert.Cert, &pool, s.cli.fetcher())
	chainDER := make([]string, 0, len(chain))
	for _, c := range chain {
		chainDER = append(chainDER, base64.StdEncoding.EncodeToString(c.Raw))
	}

	storedPassword := creds.Password
	if req.Passkey != nil {
		storedPassword = ""
	}
	u := VaultUser{
		CredentialID:      credID,
		DisplayName:       sanitizeNotificationText(req.DisplayName, 80),
		ArubaUsername:     creds.User,
		ArubaPassword:     storedPassword,
		ArubaDomain:       domain,
		ArubaEndpoint:     endpoint,
		ArubaCertificate:  strings.TrimSpace(req.ArubaCertificate),
		CachedCertID:      cert.ID,
		CachedCertDER:     base64.StdEncoding.EncodeToString(cert.Cert.Raw),
		CachedChainDER:    chainDER,
		SidetoneToken:     stToken,
		SidetoneDeviceIDs: req.SidetoneDeviceIDs,
	}
	if req.Passkey != nil {
		u.Passkeys = []VaultPasskey{*req.Passkey}
	}
	bearerToken, summary, err := s.cfg.Vault.CompleteNewUserEnrollment(inviteToken, u, req.TokenLabel)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	writeCSCJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"mode":          "new_user",
		"user":          summary,
		"bearer_token":  bearerToken,
		"csc_url":       s.cfg.BaseURL,
		"credential_id": summary.CredentialID,
	})
}

func normalizeVaultPasskeyInput(pk *VaultPasskey) error {
	if pk == nil {
		return fail(2, "passkey", "dati passkey mancanti")
	}
	if len(pk.ID) < 8 || len(pk.ID) > 512 {
		return fail(2, "passkey", "credential ID passkey non valido")
	}
	role := pk.EffectiveRole()
	pk.Role = role

	spkiDER, alg, err := extractPasskeySPKI(pk.PublicKeySPKI, pk.AttestationObject)
	if err != nil {
		return fail(2, "passkey", err.Error())
	}
	// Never persist raw attestationObject on disk.
	pk.AttestationObject = ""
	if len(spkiDER) > 0 {
		pk.PublicKeySPKI = base64.RawURLEncoding.EncodeToString(spkiDER)
		pk.PublicKeyAlg = alg
	} else {
		pk.PublicKeySPKI = ""
		pk.PublicKeyAlg = 0
	}

	if role == PasskeyRoleClient {
		if len(spkiDER) == 0 {
			return fail(2, "passkey", "chiave pubblica SPKI obbligatoria per le Passkey di accesso client/delegato")
		}
		// Never store PRF salts or encrypted secrets on client-only Passkeys.
		pk.PRFSalt = ""
		pk.EncryptedOTP = ""
		return nil
	}

	salt, err := base64.RawURLEncoding.DecodeString(pk.PRFSalt)
	if err != nil || len(salt) != 32 {
		return fail(2, "passkey", "prf_salt non valido (attesi 32 byte base64url)")
	}
	blob, err := base64.RawURLEncoding.DecodeString(pk.EncryptedOTP)
	// Minimum: 12-byte IV + 16-byte GCM tag + >=16 bytes ciphertext.
	if err != nil || len(blob) < 44 || len(blob) > 4096 {
		return fail(2, "passkey", "blob OTP cifrato non valido")
	}
	// Reject accidental plaintext otpauth:// submission!
	if strings.Contains(strings.ToLower(pk.EncryptedOTP), "otpauth") || strings.Contains(strings.ToLower(string(blob)), "otpauth://") {
		return fail(2, "passkey", "il seed OTP deve essere cifrato lato client con Passkey PRF, mai inviato in chiaro")
	}
	return nil
}

// --- OAuth 2.0 Authorization Code + PKCE (S256) Browser Login (/oauth2/authorize) ---

func validateOAuthAuthorizeParams(responseType, clientID, redirectURI, codeChallengeMethod, codeChallenge, scope string) (*url.URL, string, error) {
	if responseType != "code" {
		return nil, "", fail(2, "invalid_request", "response_type deve essere code")
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" || len(clientID) > 128 {
		return nil, "", fail(2, "invalid_request", "client_id mancante o non valido")
	}
	u, err := validateOAuthLoopbackRedirectURI(redirectURI)
	if err != nil {
		return nil, "", fail(2, "invalid_request", err.Error())
	}
	if err := validatePKCEChallenge(codeChallengeMethod, codeChallenge); err != nil {
		return nil, "", fail(2, "invalid_request", err.Error())
	}
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = "service"
	}
	if scope != "service" {
		return nil, "", fail(2, "invalid_scope", "solo scope=service è supportato su /oauth2/authorize")
	}
	return u, scope, nil
}

func (s *CSCServer) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Vault == nil || s.signerAuth == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeCSCError(w, http.StatusMethodNotAllowed, "invalid_request", "metodo HTTP non consentito")
		return
	}
	q := r.URL.Query()
	if _, _, err := validateOAuthAuthorizeParams(
		q.Get("response_type"),
		q.Get("client_id"),
		q.Get("redirect_uri"),
		q.Get("code_challenge_method"),
		q.Get("code_challenge"),
		q.Get("scope"),
	); err != nil {
		setWebSecurityHeaders(w)
		writeCSCError(w, http.StatusBadRequest, "invalid_request", safeError(err))
		return
	}
	writeWebHTML(w, http.StatusOK, cscOAuthAuthorizeHTML)
}

func (s *CSCServer) handleOAuthAuthorizeSub(w http.ResponseWriter, r *http.Request) {
	setWebSecurityHeaders(w)
	if s.cfg.Vault == nil || s.signerAuth == nil {
		http.NotFound(w, r)
		return
	}
	sub := strings.Trim(strings.TrimPrefix(r.URL.Path, "/oauth2/authorize"), "/")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeCSCError(w, http.StatusMethodNotAllowed, "invalid_request", "metodo HTTP non consentito")
		return
	}

	switch sub {
	case "begin":
		var req struct {
			CredentialID string `json:"credential_id"`
		}
		if err := decodeCSCJSON(w, r, true, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		targetCredID := strings.TrimSpace(req.CredentialID)
		ch, err := s.signerAuth.newChallenge(targetCredID)
		if err != nil {
			writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile generare challenge WebAuthn")
			return
		}
		_, rpID := s.webAuthnOrigin(r)
		allow := []string{}
		if targetCredID != "" {
			if u, ok := s.cfg.Vault.GetUser(targetCredID); ok {
				for _, pk := range u.Passkeys {
					if pk.CanLoginOAuth() {
						allow = append(allow, pk.ID)
					}
				}
			}
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"challenge":         ch,
			"rp_id":             rpID,
			"allow_credentials": allow,
		})
		return

	case "finish":
		var req struct {
			Challenge           string `json:"challenge"`
			CredentialID        string `json:"credential_id"` // Passkey WebAuthn rawId (base64url)
			ClientDataJSON      string `json:"client_data_json"`
			AuthenticatorData   string `json:"authenticator_data"`
			Signature           string `json:"signature"`
			ClientID            string `json:"client_id"`
			RedirectURI         string `json:"redirect_uri"`
			CodeChallenge       string `json:"code_challenge"`
			CodeChallengeMethod string `json:"code_challenge_method"`
			State               string `json:"state"`
			Scope               string `json:"scope"`
		}
		if err := decodeCSCJSON(w, r, false, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		redirURL, scope, err := validateOAuthAuthorizeParams(
			"code",
			req.ClientID,
			req.RedirectURI,
			req.CodeChallengeMethod,
			req.CodeChallenge,
			req.Scope,
		)
		if err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", safeError(err))
			return
		}
		ch, ok := s.signerAuth.consumeChallenge(strings.TrimSpace(req.Challenge))
		if !ok {
			writeCSCError(w, http.StatusUnauthorized, "invalid_request", "challenge WebAuthn scaduta o non valida; riprova")
			return
		}
		u, pk, found := s.cfg.Vault.FindUserByPasskeyID(strings.TrimSpace(req.CredentialID))
		if !found {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", "Passkey non riconosciuta su questo server")
			return
		}
		if ch.TargetCredID != "" && u.CredentialID != ch.TargetCredID {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", "la Passkey selezionata non corrisponde al firmatario indicato")
			return
		}
		if !pk.CanLoginOAuth() {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", "Passkey senza chiave pubblica di login: registrane una nuova dall'Area Firmatario")
			return
		}
		spkiDER, err := base64.RawURLEncoding.DecodeString(pk.PublicKeySPKI)
		if err != nil {
			writeCSCError(w, http.StatusInternalServerError, "server_error", "chiave pubblica Passkey corrotta")
			return
		}
		origin, _ := s.webAuthnOrigin(r)
		if err := verifyWebAuthnAssertion(origin, ch.Challenge, spkiDER, req.ClientDataJSON, req.AuthenticatorData, req.Signature); err != nil {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", err.Error())
			return
		}
		code, err := s.tokens.issueAuthCode(strings.TrimSpace(req.ClientID), strings.TrimSpace(req.RedirectURI), strings.TrimSpace(req.CodeChallenge), u.CredentialID, pk.ID, scope)
		if err != nil {
			writeCSCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", err.Error())
			return
		}
		rq := redirURL.Query()
		rq.Set("code", code)
		if req.State != "" {
			rq.Set("state", req.State)
		}
		redirURL.RawQuery = rq.Encode()
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"redirect_url":  redirURL.String(),
			"credential_id": u.CredentialID,
			"passkey_role":  pk.EffectiveRole(),
		})
		return
	}

	writeCSCError(w, http.StatusNotFound, "not_found", "endpoint OAuth2 sconosciuto")
}

// --- Self-service Signer Portal (/, /me/auth/..., /me/api/...) ---

func (s *CSCServer) webAuthnOrigin(r *http.Request) (origin, rpID string) {
	if s.cfg.BaseURL != "" {
		if u, err := url.Parse(s.cfg.BaseURL); err == nil && u.Scheme != "" && u.Host != "" {
			return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), u.Hostname()
		}
	}
	scheme := "https"
	if r != nil && r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	}
	host := ""
	if r != nil {
		host = r.Host
	}
	if u, err := url.Parse(scheme + "://" + host); err == nil && u.Hostname() != "" {
		return scheme + "://" + strings.ToLower(u.Host), u.Hostname()
	}
	return "", ""
}

func (s *CSCServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if s.cfg.Vault == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeWebHTML(w, http.StatusOK, cscSignerHTML)
}

func (s *CSCServer) requireSignerSession(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setWebSecurityHeaders(w)
		if s.cfg.Vault == nil || s.signerAuth == nil {
			writeCSCError(w, http.StatusNotFound, "not_found", "portale firmatario non attivo")
			return
		}
		auth := r.Header.Get("Authorization")
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeCSCError(w, http.StatusUnauthorized, "invalid_token", "sessione firmatario mancante")
			return
		}
		credID, ok := s.signerAuth.validateSession(strings.TrimSpace(parts[1]))
		if !ok {
			writeCSCError(w, http.StatusUnauthorized, "invalid_token", "sessione firmatario scaduta o non valida")
			return
		}
		next(w, r, credID)
	}
}

func (s *CSCServer) handleMeAuth(w http.ResponseWriter, r *http.Request) {
	setWebSecurityHeaders(w)
	if s.cfg.Vault == nil || s.signerAuth == nil {
		http.NotFound(w, r)
		return
	}
	sub := strings.Trim(strings.TrimPrefix(r.URL.Path, "/me/auth"), "/")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeCSCError(w, http.StatusMethodNotAllowed, "invalid_request", "metodo HTTP non consentito")
		return
	}

	switch sub {
	case "begin":
		var req struct {
			CredentialID string `json:"credential_id"`
		}
		if err := decodeCSCJSON(w, r, true, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		targetCredID := strings.TrimSpace(req.CredentialID)
		ch, err := s.signerAuth.newChallenge(targetCredID)
		if err != nil {
			writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile generare challenge WebAuthn")
			return
		}
		_, rpID := s.webAuthnOrigin(r)
		allow := []string{}
		if targetCredID != "" {
			if u, ok := s.cfg.Vault.GetUser(targetCredID); ok {
				for _, pk := range u.Passkeys {
					if pk.CanLoginPortal() {
						allow = append(allow, pk.ID)
					}
				}
			}
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"challenge":         ch,
			"rp_id":             rpID,
			"allow_credentials": allow,
		})
		return

	case "finish":
		var req struct {
			Challenge         string `json:"challenge"`
			CredentialID      string `json:"credential_id"` // Passkey WebAuthn rawId (base64url)
			ClientDataJSON    string `json:"client_data_json"`
			AuthenticatorData string `json:"authenticator_data"`
			Signature         string `json:"signature"`
		}
		if err := decodeCSCJSON(w, r, false, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		ch, ok := s.signerAuth.consumeChallenge(strings.TrimSpace(req.Challenge))
		if !ok {
			writeCSCError(w, http.StatusUnauthorized, "invalid_request", "challenge WebAuthn scaduta o non valida; riprova")
			return
		}
		u, pk, found := s.cfg.Vault.FindUserByPasskeyID(strings.TrimSpace(req.CredentialID))
		if !found {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", "Passkey non riconosciuta su questo server")
			return
		}
		if ch.TargetCredID != "" && u.CredentialID != ch.TargetCredID {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", "la Passkey selezionata non corrisponde al firmatario indicato")
			return
		}
		if pk.EffectiveRole() == PasskeyRoleClient {
			writeCSCError(w, http.StatusForbidden, "access_denied", "Questa è una Passkey di solo accesso client (Darkline). Per accedere all'Area Firmatario usa una Passkey Titolare.")
			return
		}
		if pk.PublicKeySPKI == "" {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", "Questa Passkey è stata registrata solo per la firma (senza chiave pubblica di login). Usa un link invito dall'amministratore per aggiungere una nuova Passkey.")
			return
		}
		spkiDER, err := base64.RawURLEncoding.DecodeString(pk.PublicKeySPKI)
		if err != nil {
			writeCSCError(w, http.StatusInternalServerError, "server_error", "chiave pubblica Passkey corrotta")
			return
		}
		origin, _ := s.webAuthnOrigin(r)
		if err := verifyWebAuthnAssertion(origin, ch.Challenge, spkiDER, req.ClientDataJSON, req.AuthenticatorData, req.Signature); err != nil {
			writeCSCError(w, http.StatusUnauthorized, "access_denied", err.Error())
			return
		}
		sessTok, expiresIn, err := s.signerAuth.issueSession(u.CredentialID)
		if err != nil {
			writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile creare la sessione firmatario")
			return
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"session_token": sessTok,
			"expires_in":    expiresIn,
			"credential_id": u.CredentialID,
		})
		return

	case "logout":
		auth := r.Header.Get("Authorization")
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			s.signerAuth.revokeSession(strings.TrimSpace(parts[1]))
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	writeCSCError(w, http.StatusNotFound, "not_found", "endpoint autenticazione firmatario sconosciuto")
}

func (s *CSCServer) handleMeAPI(w http.ResponseWriter, r *http.Request, credID string) {
	sub := strings.Trim(strings.TrimPrefix(r.URL.Path, "/me/api"), "/")

	switch {
	case sub == "profile" && r.Method == http.MethodGet:
		u, ok := s.cfg.Vault.GetUser(credID)
		if !ok {
			writeCSCError(w, http.StatusNotFound, "not_found", "firmatario non trovato")
			return
		}
		var certMeta map[string]any
		if u.CachedCertDER != "" {
			if raw, err := base64.StdEncoding.DecodeString(u.CachedCertDER); err == nil {
				if parsed, err := x509.ParseCertificate(raw); err == nil {
					certMeta = map[string]any{
						"cert_id":    u.CachedCertID,
						"subject":    parsed.Subject.String(),
						"issuer":     parsed.Issuer.String(),
						"serial":     parsed.SerialNumber.Text(16),
						"not_before": parsed.NotBefore.UTC().Format(time.RFC3339),
						"not_after":  parsed.NotAfter.UTC().Format(time.RFC3339),
					}
				}
			}
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"user":                summarizeVaultUser(u),
			"csc_url":             s.cfg.BaseURL,
			"certificate":         certMeta,
			"sidetone_configured": s.approverForCredential(credID) != nil,
		})
		return

	case sub == "tokens" && r.Method == http.MethodPost:
		var req struct {
			Label string `json:"label"`
		}
		if err := decodeCSCJSON(w, r, true, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		rawTok, pub, err := s.cfg.Vault.IssueUserToken(credID, req.Label)
		if err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"token":         pub,
			"bearer_token":  rawTok,
			"csc_url":       s.cfg.BaseURL,
			"credential_id": credID,
		})
		return

	case strings.HasPrefix(sub, "tokens/") && r.Method == http.MethodDelete:
		tokID := strings.TrimPrefix(sub, "tokens/")
		if tokID == "" || strings.Contains(tokID, "/") {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "token ID non valido")
			return
		}
		if err := s.cfg.Vault.RevokeUserToken(credID, tokID); err != nil {
			writeCSCError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
		return

	case sub == "passkeys" && r.Method == http.MethodPost:
		var req struct {
			Passkey *VaultPasskey `json:"passkey"`
		}
		if err := decodeCSCJSON(w, r, false, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if err := normalizeVaultPasskeyInput(req.Passkey); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		clearPassword := req.Passkey.EffectiveRole() == PasskeyRoleSigner
		summary, err := s.cfg.Vault.AddPasskeyDirect(credID, *req.Passkey, clearPassword)
		if err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"ok":   true,
			"user": summary,
		})
		return

	case sub == "client-invites" && r.Method == http.MethodPost:
		var req struct {
			Label      string `json:"label"`
			TTLMinutes int    `json:"ttl_minutes"`
		}
		if err := decodeCSCJSON(w, r, true, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		ttl := vaultDefaultInviteTTL
		if req.TTLMinutes > 0 && req.TTLMinutes <= 60 {
			ttl = time.Duration(req.TTLMinutes) * time.Minute
		}
		tok, exp, err := s.cfg.Vault.CreateClientPasskeyInvite(credID, req.Label, ttl)
		if err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", safeError(err))
			return
		}
		enrollURL := strings.TrimRight(s.cfg.BaseURL, "/") + "/enroll/" + tok
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"invite_token": tok,
			"enroll_url":   enrollURL,
			"expires_at":   exp.UTC().Format(time.RFC3339),
		})
		return

	case strings.HasPrefix(sub, "passkeys/") && r.Method == http.MethodDelete:
		pkID := strings.TrimPrefix(sub, "passkeys/")
		if pkID == "" || strings.Contains(pkID, "/") {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "passkey ID non valido")
			return
		}
		if err := s.cfg.Vault.RemovePasskey(credID, pkID); err != nil {
			writeCSCError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
		return

	case sub == "sidetone" && r.Method == http.MethodPatch:
		var req struct {
			SidetoneToken     string   `json:"sidetone_token"`
			ClearToken        bool     `json:"clear_token"`
			SidetoneDeviceIDs []string `json:"sidetone_device_ids"`
		}
		if err := decodeCSCJSON(w, r, false, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		stToken := strings.TrimSpace(req.SidetoneToken)
		if stToken != "" && !req.ClearToken {
			if _, err := NewSidetoneClient(SidetoneConfig{
				BaseURL:   s.cfg.SidetoneBaseURL,
				Token:     stToken,
				Mode:      OOBModeReply,
				DeviceIDs: req.SidetoneDeviceIDs,
			}); err != nil {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", safeError(err))
				return
			}
		}
		var cleanedDevs []string
		if req.SidetoneDeviceIDs != nil {
			cleanedDevs = make([]string, 0, len(req.SidetoneDeviceIDs))
			for _, d := range req.SidetoneDeviceIDs {
				if d = strings.TrimSpace(d); d != "" {
					cleanedDevs = append(cleanedDevs, d)
				}
			}
		}
		summary, err := s.cfg.Vault.UpdateUserSidetone(credID, stToken, cleanedDevs, req.ClearToken)
		if err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"ok":   true,
			"user": summary,
		})
		return

	case sub == "sidetone/test" && r.Method == http.MethodPost:
		ap := s.approverForCredential(credID)
		if ap == nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "nessun servizio Sidetone configurato per questo firmatario")
			return
		}
		corrID, _ := shortRandomID("test_")
		res, err := ap.Start(r.Context(), OOBRequest{
			CorrelationID:    corrID,
			Title:            s.cfg.SidetoneTitle,
			Prompt:           "Notifica di test per " + credID + " — Aruba Sign CSC è raggiungibile.",
			URL:              s.cfg.BaseURL,
			Mode:             OOBModeApproval,
			ExpiresInSeconds: 60,
		})
		if err != nil {
			writeCSCError(w, http.StatusBadGateway, "server_error", safeError(err))
			return
		}
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"delivered": res.Delivered,
			"event_id":  res.EventID,
		})
		return
	}

	writeCSCError(w, http.StatusNotFound, "not_found", "endpoint firmatario sconosciuto")
}

// --- Admin UI & API (/admin, /admin/api/...) ---

func (s *CSCServer) handleAdminUI(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Vault == nil || s.cfg.AdminToken == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeWebHTML(w, http.StatusOK, cscAdminHTML)
}

func (s *CSCServer) handleAdminAPI(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/admin/api")
	sub = strings.Trim(sub, "/")

	switch {
	case sub == "users" && r.Method == http.MethodGet:
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"users":      s.cfg.Vault.ListSummaries(),
			"public_url": s.cfg.BaseURL,
		})
		return

	case sub == "invites" && r.Method == http.MethodPost:
		var req struct {
			TargetCredentialID string `json:"target_credential_id"`
			Label              string `json:"label"`
			TTLMinutes         int    `json:"ttl_minutes"`
		}
		if err := decodeCSCJSON(w, r, true, &req); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		ttl := vaultDefaultInviteTTL
		if req.TTLMinutes > 0 && req.TTLMinutes <= 60 {
			ttl = time.Duration(req.TTLMinutes) * time.Minute
		}
		tok, exp, err := s.cfg.Vault.CreateInvite(strings.TrimSpace(req.TargetCredentialID), req.Label, ttl)
		if err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", safeError(err))
			return
		}
		enrollURL := strings.TrimRight(s.cfg.BaseURL, "/") + "/enroll/" + tok
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"invite_token": tok,
			"enroll_url":   enrollURL,
			"expires_at":   exp.UTC().Format(time.RFC3339),
		})
		return

	case strings.HasPrefix(sub, "users/"):
		rest := strings.TrimPrefix(sub, "users/")
		parts := strings.Split(rest, "/")
		credID := parts[0]
		if credID == "" {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "credentialID mancante")
			return
		}
		// DELETE /admin/api/users/{credID}
		if len(parts) == 1 && r.Method == http.MethodDelete {
			if err := s.cfg.Vault.DeleteUser(credID); err != nil {
				writeCSCError(w, http.StatusNotFound, "not_found", err.Error())
				return
			}
			writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		// POST /admin/api/users/{credID}/tokens
		if len(parts) == 2 && parts[1] == "tokens" && r.Method == http.MethodPost {
			var req struct {
				Label string `json:"label"`
			}
			if err := decodeCSCJSON(w, r, true, &req); err != nil {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			rawTok, pub, err := s.cfg.Vault.IssueUserToken(credID, req.Label)
			if err != nil {
				writeCSCError(w, http.StatusNotFound, "not_found", err.Error())
				return
			}
			writeCSCJSON(w, http.StatusOK, map[string]any{
				"token":        pub,
				"bearer_token": rawTok,
				"csc_url":      s.cfg.BaseURL,
			})
			return
		}
		// DELETE /admin/api/users/{credID}/tokens/{tokID}
		if len(parts) == 3 && parts[1] == "tokens" && r.Method == http.MethodDelete {
			if err := s.cfg.Vault.RevokeUserToken(credID, parts[2]); err != nil {
				writeCSCError(w, http.StatusNotFound, "not_found", err.Error())
				return
			}
			writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		// DELETE /admin/api/users/{credID}/passkeys/{pkID}
		if len(parts) == 3 && parts[1] == "passkeys" && r.Method == http.MethodDelete {
			if err := s.cfg.Vault.RemovePasskey(credID, parts[2]); err != nil {
				writeCSCError(w, http.StatusNotFound, "not_found", err.Error())
				return
			}
			writeCSCJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
	}
	writeCSCError(w, http.StatusNotFound, "not_found", "endpoint admin sconosciuto")
}

func ternaryStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// --- Embedded static HTML & WebAuthn PRF / WebCrypto TOTP JS ---

const cscBaseCSS = `
:root{color-scheme:dark light;--bg:#0b0f14;--card:#131a22;--border:#243040;--text:#e6edf3;--muted:#8b9bb0;--accent:#2dd4bf;--danger:#f87171;--ok:#34d399}
*{box-sizing:border-box}body{margin:0;padding:16px;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}
.wrap{max-width:520px;margin:24px auto}.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:22px;box-shadow:0 10px 30px rgba(0,0,0,.35)}
h1{margin:0 0 8px;font-size:20px}h2{margin:18px 0 8px;font-size:15px;color:var(--muted)}p{margin:8px 0;color:var(--muted);font-size:14px}
.kv{background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:10px;padding:12px;margin:14px 0;font-size:13px}
.kv div{margin:4px 0;word-break:break-word}.kv b{color:var(--text)}code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;background:rgba(255,255,255,.07);padding:2px 6px;border-radius:6px}
label{display:block;margin:12px 0 4px;font-size:13px;color:var(--muted)}
input,select{width:100%;padding:11px 12px;border-radius:10px;border:1px solid var(--border);background:#0d131a;color:var(--text);font-size:15px}
button{width:100%;padding:13px 16px;border-radius:12px;border:0;font-size:15px;font-weight:600;cursor:pointer;margin-top:10px}
.btn-primary{background:var(--accent);color:#042f2e}.btn-danger{background:transparent;border:1px solid var(--danger);color:var(--danger)}.btn-ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
.btn-sm{width:auto;padding:7px 11px;font-size:12px;margin:4px 4px 0 0;border-radius:8px}
button:disabled{opacity:.5;cursor:not-allowed}
.msg{margin-top:12px;padding:11px 12px;border-radius:10px;font-size:13px;display:none}.msg.ok{display:block;background:rgba(52,211,153,.14);border:1px solid var(--ok);color:var(--ok)}.msg.err{display:block;background:rgba(248,113,113,.14);border:1px solid var(--danger);color:var(--danger)}.msg.info{display:block;background:rgba(45,212,191,.12);border:1px solid var(--accent);color:var(--text)}
.hidden{display:none!important}.row{border-top:1px solid var(--border);padding:12px 0}.row:first-child{border-top:0}
details{margin-top:14px;font-size:13px;color:var(--muted)}summary{cursor:pointer;padding:6px 0}
.secret-box{background:#090d12;border:1px solid var(--accent);border-radius:10px;padding:12px;margin:10px 0;font-family:ui-monospace,monospace;font-size:12px;word-break:break-all;white-space:pre-wrap;user-select:all}
.badge{display:inline-block;font-size:11px;padding:2px 7px;border-radius:99px;margin-left:6px;border:1px solid var(--border);color:var(--muted);vertical-align:middle}
.badge.ok{border-color:var(--ok);color:var(--ok)}.badge.warn{border-color:#f59e0b;color:#f59e0b}
.flex{display:flex;gap:8px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.cfg-card{background:#090d12;border:1px solid var(--border);border-radius:12px;padding:14px;margin:12px 0}
.cfg-card.highlight{border-color:var(--accent)}
.cfg-field{padding:9px 0;border-top:1px solid var(--border)}.cfg-field:first-child{border-top:0;padding-top:0}
.cfg-lbl{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin-bottom:4px}
.cfg-val-row{display:flex;gap:8px;align-items:center}
.cfg-val{flex:1;min-width:0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;color:var(--text);background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:8px;padding:8px 10px;word-break:break-all;user-select:all}
.cfg-val.secret{border-color:var(--accent);color:#5eead4}
.btn-copy{width:auto;margin:0;padding:8px 11px;font-size:12px;border-radius:8px;background:rgba(255,255,255,.06);border:1px solid var(--border);color:var(--text);white-space:nowrap}
.btn-copy:hover{border-color:var(--accent)}
.tabs{display:flex;gap:6px;margin:14px 0 8px}
.tab{flex:1;margin:0;padding:8px 10px;font-size:13px;border-radius:9px;background:transparent;border:1px solid var(--border);color:var(--muted)}
.tab.active{background:rgba(45,212,191,.14);border-color:var(--accent);color:var(--text)}
.steps{margin:8px 0 4px;padding-left:18px;font-size:13px;color:var(--muted)}
.steps li{margin:6px 0}.steps b{color:var(--text)}
a.btn-link{display:block;width:100%;text-align:center;text-decoration:none;padding:12px 16px;border-radius:12px;margin-top:10px;font-size:14px;font-weight:600;border:1px solid var(--border);color:var(--text)}
`

const cscSignerHTML = `<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Aruba Sign CSC — Area Firmatario</title><style>` + cscBaseCSS + `</style></head><body data-page="signer"><div class="wrap"><div class="card">
<h1>Aruba Sign CSC</h1>
<p id="subtitle">Accedi alla tua area firmatario con Passkey.</p>

<div id="login-box">
  <button id="btn-pk-login" class="btn-primary">Accedi con Passkey (Face ID / 1Password)</button>
  <details>
    <summary>Specifica username / Credential ID (opzionale)</summary>
    <label for="login-cred-id">Username / Credential ID</label>
    <input id="login-cred-id" autocomplete="username" placeholder="lascia vuoto per Passkey automatica">
  </details>
</div>

<div id="panel" class="hidden">
  <div id="profile-kv" class="kv"></div>

  <h2>Token di accesso Darkline / CSC</h2>
  <p>Ogni token è personale e limitato solo al tuo certificato di firma.</p>
  <div id="tokens-list"></div>
  <label for="new-tok-label">Nome nuovo dispositivo</label>
  <input id="new-tok-label" placeholder="es. Darkline Mac, Darkline iPhone" value="Darkline">
  <button id="btn-new-tok" class="btn-primary">+ Genera nuovo Bearer Token</button>
  <div id="new-tok-out" class="hidden"></div>
  <details id="guide-details">
    <summary>Guida configurazione Darkline e client CSC v2</summary>
    <div id="guide-box"></div>
  </details>

  <h2>Passkey Titolare (Firma + Gestione)</h2>
  <p>Zero-knowledge WebAuthn PRF: cifra password Aruba e seed TOTP sul tuo dispositivo. È l'unica abilitata ad <b>approvare le firme</b> e a gestire questa pagina.</p>
  <div id="signer-pks-list"></div>
  <details id="add-pk-details">
    <summary>+ Aggiungi nuova Passkey Titolare</summary>
    <label for="me-pk-label">Nome Passkey</label>
    <input id="me-pk-label" value="1Password / iCloud Passkey">
    <label for="me-aruba-pass">Password firma remota Aruba (cifrata solo nella Passkey)</label>
    <input id="me-aruba-pass" type="password" autocomplete="current-password">
    <label for="me-otp-uri">URI otpauth://totp/... (cifrato solo nella Passkey)</label>
    <input id="me-otp-uri" type="password" autocomplete="off" placeholder="otpauth://totp/Aruba?secret=...&algorithm=SHA256&digits=8&period=30">
    <button id="btn-add-pk" class="btn-primary">Registra Passkey Titolare con Face ID / 1Password</button>
  </details>

  <h2>Accesso Darkline / Delegati (solo login, nessuna firma)</h2>
  <p>Salva <b>solo la chiave pubblica</b> (zero password e zero seed OTP): serve per accedere in 1-tap su Darkline (<b>Browser / OAuth2 PKCE</b>) e inviare richieste di firma. Ogni firma richiede comunque la tua approvazione via Sidetone + Passkey Titolare.</p>
  <div id="client-pks-list"></div>
  <label for="me-client-pk-label">Nome dispositivo o delegato</label>
  <input id="me-client-pk-label" placeholder="es. Darkline Mac, Segreteria" value="Darkline">
  <button id="btn-add-client-pk" class="btn-primary">+ Registra questo dispositivo (solo login Darkline)</button>
  <button id="btn-new-client-invite" class="btn-ghost">+ Crea link invito delegato (15 min)</button>
  <div id="client-invite-out" class="hidden">
    <h2>Link invito delegato monouso (solo accesso Darkline)</h2>
    <div id="client-invite-url" class="secret-box"></div>
    <button id="btn-copy-client-invite" class="btn-ghost">Copia link invito</button>
  </div>

  <h2>Notifiche Sidetone</h2>
  <p id="st-status"></p>
  <button id="btn-st-test" class="btn-ghost">Invia notifica Sidetone di test</button>
  <details id="st-edit-details">
    <summary>Configura token o device ID Sidetone</summary>
    <label for="me-st-token">Token Sidetone dedicato (whk_... o hark_..., lascia vuoto per non cambiare)</label>
    <input id="me-st-token" type="password" autocomplete="off" placeholder="whk_...">
    <label for="me-st-devices">Device ID Sidetone (separati da virgola, vuoto = tutti i dispositivi)</label>
    <input id="me-st-devices" placeholder="dev_...">
    <button id="btn-st-save" class="btn-ghost">Salva impostazioni Sidetone</button>
    <button id="btn-st-reset" class="btn-danger">Usa servizio Sidetone predefinito del server</button>
  </details>

  <button id="btn-me-logout" class="btn-ghost">Esci</button>
</div>

<div id="msg" class="msg"></div>
</div></div><script src="/oob/app.js"></script></body></html>`

const cscOAuthAuthorizeHTML = `<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Aruba Sign CSC — Autorizza accesso Darkline</title><style>` + cscBaseCSS + `</style></head><body data-page="oauth_authorize"><div class="wrap"><div class="card">
<h1>Autorizza accesso client CSC</h1>
<p id="subtitle">Un client sta richiedendo l'accesso per inviare richieste di firma.</p>
<div id="oauth-details" class="kv"></div>
<p>Questa autorizzazione consente <b>solo di collegare il client e inviare richieste di firma</b>. Ogni singola firma richiede comunque l'approvazione esplicita del titolare tramite Sidetone + Passkey Titolare.</p>
<button id="btn-oauth-allow" class="btn-primary">Autorizza con Passkey (Face ID / 1Password)</button>
<details>
  <summary>Specifica username / Credential ID (opzionale)</summary>
  <label for="oauth-cred-id">Username / Credential ID</label>
  <input id="oauth-cred-id" autocomplete="username" placeholder="lascia vuoto per Passkey automatica">
</details>
<button id="btn-oauth-deny" class="btn-danger">Annulla</button>
<div id="msg" class="msg"></div>
</div></div><script src="/oob/app.js"></script></body></html>`

const cscOOBHTML = `<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Aruba Sign — Autorizza firma</title><style>` + cscBaseCSS + `</style></head><body data-page="oob"><div class="wrap"><div class="card">
<h1>Autorizzazione firma remota</h1>
<p id="subtitle">Caricamento dettagli richiesta…</p>
<div id="details" class="kv hidden"></div>
<div id="passkey-box" class="hidden">
  <label id="pk-select-label" for="pk-select" class="hidden">Passkey</label>
  <select id="pk-select" class="hidden"></select>
  <button id="btn-passkey" class="btn-primary">Approva con Face ID / Passkey</button>
</div>
<details id="manual-box" class="hidden">
  <summary>Inserisci credenziali manualmente</summary>
  <div id="manual-pass-wrap" class="hidden">
    <label for="manual-pass">Password firma remota Aruba</label>
    <input id="manual-pass" type="password" autocomplete="current-password">
  </div>
  <label for="manual-otp">Codice OTP (6 o 8 cifre)</label>
  <input id="manual-otp" inputmode="numeric" autocomplete="one-time-code" placeholder="12345678" maxlength="12">
  <button id="btn-manual" class="btn-ghost">Invia e autorizza</button>
</details>
<button id="btn-deny" class="btn-danger hidden">Rifiuta firma</button>
<div id="msg" class="msg"></div>
</div></div><script src="/oob/app.js"></script></body></html>`

const cscEnrollHTML = `<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Aruba Sign — Registrazione firmatario</title><style>` + cscBaseCSS + `</style></head><body data-page="enroll"><div class="wrap"><div class="card">
<h1 id="title">Registrazione firmatario</h1>
<p id="subtitle">Verifica invito…</p>
<div id="form-wrap" class="hidden">
  <div id="user-fields">
    <label for="aruba-user">Username Aruba (esposto come credentialID)</label>
    <input id="aruba-user" autocomplete="username" placeholder="es. nome.cognome">
    <label for="display-name">Nome visualizzato (opzionale)</label>
    <input id="display-name" placeholder="es. Mario Rossi">
    <label for="aruba-cert">Certificato ID o SHA-256 (opzionale)</label>
    <input id="aruba-cert" placeholder="lascia vuoto se hai un solo certificato">
    <label for="st-token">Token Sidetone dedicato (opzionale, whk_... o hark_...)</label>
    <input id="st-token" type="password" placeholder="vuoto = usa il servizio Sidetone del server">
    <label for="st-devices">Sidetone Device ID (opzionale, separati da virgola)</label>
    <input id="st-devices" placeholder="dev_...">
  </div>
  <h2>Passkey Face ID (zero-knowledge password + seed TOTP)</h2>
  <p>Con la Passkey, sia la <b>password Aruba</b> sia l'URI <code>otpauth://totp/...</code> vengono cifrati nel browser con WebAuthn PRF: sul server non viene salvato né il seed né la password (solo il certificato pubblico X.509 verificato una tantum).</p>
  <label for="aruba-pass">Password firma remota Aruba</label>
  <input id="aruba-pass" type="password" autocomplete="current-password">
  <label for="otp-uri">URI otpauth://totp/... (richiesto per Passkey; lascia vuoto per solo OTP manuale/reply)</label>
  <input id="otp-uri" type="password" autocomplete="off" placeholder="otpauth://totp/Aruba?secret=...&algorithm=SHA256&digits=8&period=30">
  <label for="pk-label">Nome Passkey</label>
  <input id="pk-label" value="iPhone / iCloud Passkey">
  <button id="btn-enroll-pk" class="btn-primary">Registra Passkey (Face ID) e salva</button>
  <button id="btn-enroll-nopk" class="btn-ghost">Salva senza Passkey (solo OTP manuale/reply)</button>
</div>
<div id="client-pk-wrap" class="hidden">
  <p>Questa Passkey salva <b>solo la chiave pubblica</b> (nessuna password Aruba e nessun seed TOTP): abilita esclusivamente il login su <b>Darkline (Browser / OAuth2 PKCE)</b> e l'invio di richieste di firma.</p>
  <label for="client-pk-label">Nome dispositivo o delegato</label>
  <input id="client-pk-label" value="Darkline">
  <button id="btn-enroll-client-pk" class="btn-primary">Registra Passkey di accesso Darkline</button>
</div>
<div id="done-wrap" class="hidden">
  <div id="done-box"></div>
  <a id="done-portal-link" href="/" class="btn-link">Vai alla tua Area Firmatario (/) →</a>
</div>
<div id="msg" class="msg"></div>
</div></div><script src="/oob/app.js"></script></body></html>`

const cscAdminHTML = `<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Aruba Sign CSC — Admin</title><style>` + cscBaseCSS + `</style></head><body data-page="admin"><div class="wrap"><div class="card">
<h1>Aruba Sign CSC — Gestione firmatari</h1>
<div id="login-box">
  <label for="admin-token">Admin Bearer Token</label>
  <input id="admin-token" type="password" autocomplete="off" placeholder="ARUBA_CSC_ADMIN_TOKEN">
  <button id="btn-login" class="btn-primary">Accedi</button>
</div>
<div id="panel" class="hidden">
  <button id="btn-new-invite" class="btn-primary">+ Crea link invito nuovo firmatario (15 min)</button>
  <div id="invite-out" class="hidden">
    <h2>Link di registrazione monouso</h2>
    <div id="invite-url" class="secret-box"></div>
    <button id="btn-copy-invite" class="btn-ghost">Copia link invito</button>
  </div>
  <h2>Firmatari registrati</h2>
  <div id="users-list"></div>
  <button id="btn-logout" class="btn-ghost">Esci</button>
</div>
<div id="msg" class="msg"></div>
</div></div><script src="/oob/app.js"></script></body></html>`

// cscWebAppJS implements pure-WebCrypto RFC 6238 TOTP, WebAuthn PRF AES-256-GCM
// encryption/decryption (zero-knowledge TOTP seed), and the /oob, /enroll, /admin UIs.
const cscWebAppJS = `(function(){
"use strict";
const $=id=>document.getElementById(id);
const showMsg=(kind,text)=>{const m=$("msg");if(!m)return;m.className="msg "+kind;m.textContent=text;};

function toBytes(v){
  if(!v)return null;
  if(v instanceof Uint8Array)return new Uint8Array(v);
  if(v instanceof ArrayBuffer||Object.prototype.toString.call(v)==="[object ArrayBuffer]")return new Uint8Array(new Uint8Array(v));
  if(ArrayBuffer.isView(v))return new Uint8Array(new Uint8Array(v.buffer,v.byteOffset,v.byteLength));
  if(Array.isArray(v))return new Uint8Array(v);
  if(typeof v==="string"&&v.length>0)return b64uDec(v);
  if(typeof v==="object"){
    if(v.buffer&&typeof v.byteLength==="number")return new Uint8Array(new Uint8Array(v.buffer,v.byteOffset||0,v.byteLength));
    if(Array.isArray(v.data))return new Uint8Array(v.data);
    const keys=Object.keys(v);
    if(keys.length>0&&keys.every(k=>/^\d+$/.test(k))){
      const out=new Uint8Array(keys.length);
      for(let i=0;i<keys.length;i++)out[i]=Number(v[i]);
      return out;
    }
  }
  return null;
}
function b64uEnc(bytes){
  const a=toBytes(bytes);
  if(!a)throw new Error("Dati binari non validi");
  let s="";for(let i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);
  return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
function b64uDec(str){
  const pad=str.length%4?4-(str.length%4):0;
  const b64=(str+"=".repeat(pad)).replace(/-/g,"+").replace(/_/g,"/");
  const bin=atob(b64);const out=new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
  return out;
}
function base32Dec(input){
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean=input.toUpperCase().replace(/[^A-Z2-7]/g,"");
  if(!clean.length)throw new Error("Secret Base32 vuoto");
  let bits=0,val=0;const out=[];
  for(let i=0;i<clean.length;i++){
    val=(val<<5)|alphabet.indexOf(clean[i]);bits+=5;
    if(bits>=8){out.push((val>>>(bits-8))&255);bits-=8;}
  }
  return new Uint8Array(out);
}
function parseOtpAuth(uri){
  let u;try{u=new URL(uri.trim());}catch{throw new Error("URI otpauth:// non valido");}
  if(u.protocol!=="otpauth:"||u.hostname.toLowerCase()!=="totp")throw new Error("Supportato solo otpauth://totp/...");
  const secret=u.searchParams.get("secret");if(!secret)throw new Error("Parametro secret mancante");
  const digits=parseInt(u.searchParams.get("digits")||"6",10);
  if(digits!==6&&digits!==8)throw new Error("Cifre TOTP non valide (6 o 8)");
  const period=parseInt(u.searchParams.get("period")||"30",10);
  if(!Number.isFinite(period)||period<1||period>300)throw new Error("Periodo TOTP non valido");
  const algRaw=(u.searchParams.get("algorithm")||"SHA1").toUpperCase();
  const algMap={SHA1:"SHA-1",SHA256:"SHA-256",SHA512:"SHA-512"};
  if(!algMap[algRaw])throw new Error("Algoritmo TOTP non supportato: "+algRaw);
  return{secretBytes:base32Dec(secret),hash:algMap[algRaw],digits,period};
}
async function generateTOTP(parsed,nowMs){
  const counter=Math.floor(nowMs/1000/parsed.period);
  const buf=new ArrayBuffer(8);const view=new DataView(buf);
  view.setUint32(0,Math.floor(counter/0x100000000));
  view.setUint32(4,counter>>>0);
  const key=await crypto.subtle.importKey("raw",parsed.secretBytes,{name:"HMAC",hash:parsed.hash},false,["sign"]);
  const mac=new Uint8Array(await crypto.subtle.sign("HMAC",key,buf));
  const off=mac[mac.length-1]&0x0f;
  const bin=((mac[off]&0x7f)<<24)|((mac[off+1]&0xff)<<16)|((mac[off+2]&0xff)<<8)|(mac[off+3]&0xff);
  return String(bin%(10**parsed.digits)).padStart(parsed.digits,"0");
}
async function derivePRFKey(prfOut,salt){
  const keyBytes=toBytes(prfOut);
  const saltBytes=toBytes(salt);
  if(!keyBytes||keyBytes.byteLength<16)throw new Error("Chiave PRF non valida o vuota");
  if(!saltBytes||saltBytes.byteLength<16)throw new Error("Salt PRF non valido");
  const base=await crypto.subtle.importKey("raw",keyBytes,"HKDF",false,["deriveKey"]);
  return crypto.subtle.deriveKey(
    {name:"HKDF",hash:"SHA-256",salt:saltBytes,info:new TextEncoder().encode("aruba-sign-otp-prf-v1")},
    base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]
  );
}
async function encryptOTPWithPRF(prfOut,salt,otpURI){
  const key=await derivePRFKey(prfOut,salt);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(otpURI)));
  const combined=new Uint8Array(iv.length+ct.length);
  combined.set(iv,0);combined.set(ct,iv.length);
  return b64uEnc(combined);
}
async function decryptOTPWithPRF(prfOut,salt,blobB64u){
  const combined=b64uDec(blobB64u);
  if(combined.length<29)throw new Error("Blob cifrato corrotto");
  const iv=combined.slice(0,12),ct=combined.slice(12);
  const key=await derivePRFKey(prfOut,salt);
  const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv},key,ct);
  return new TextDecoder().decode(pt);
}
async function createPasskeyAndEncryptOTP(userName,displayName,label,otpURI,arubaPassword){
  if(!window.PublicKeyCredential||!navigator.credentials)throw new Error("WebAuthn non supportato su questo browser");
  const parsed=parseOtpAuth(otpURI);
  await generateTOTP(parsed,Date.now()); // validate TOTP locally before encrypting
  const prfSalt=crypto.getRandomValues(new Uint8Array(32));
  const challenge=crypto.getRandomValues(new Uint8Array(32));
  const userId=crypto.getRandomValues(new Uint8Array(16));
  const cred=await navigator.credentials.create({
    publicKey:{
      challenge,
      rp:{id:location.hostname,name:"Aruba Sign CSC"},
      user:{id:userId,name:userName,displayName:displayName||userName},
      pubKeyCredParams:[{type:"public-key",alg:-7},{type:"public-key",alg:-257}],
      authenticatorSelection:{residentKey:"preferred",userVerification:"required"},
      timeout:120000,
      extensions:{prf:{eval:{first:prfSalt}}}
    }
  });
  if(!cred)throw new Error("Registrazione Passkey annullata");
  const rawIdBytes=toBytes(cred.rawId)||(cred.id?b64uDec(cred.id):null);
  if(!rawIdBytes||!rawIdBytes.byteLength)throw new Error("ID credenziale Passkey non valido");
  const prfRes=cred.getClientExtensionResults()?.prf;
  let prfBytes=toBytes(prfRes?.results?.first);
  if(!prfBytes||prfBytes.byteLength<16){
    if(!prfRes?.enabled)throw new Error("Questo dispositivo/browser non supporta l'estensione WebAuthn PRF (usa Safari iOS 18+/macOS, Chrome o 1Password con PRF, oppure salva senza Passkey)");
    const assertChallenge=crypto.getRandomValues(new Uint8Array(32));
    const assertion=await navigator.credentials.get({
      publicKey:{
        challenge:assertChallenge,
        rpId:location.hostname,
        allowCredentials:[{type:"public-key",id:rawIdBytes}],
        userVerification:"required",
        timeout:120000,
        extensions:{prf:{eval:{first:prfSalt}}}
      }
    });
    prfBytes=toBytes(assertion?.getClientExtensionResults()?.prf?.results?.first);
  }
  if(!prfBytes||prfBytes.byteLength<16)throw new Error("Output WebAuthn PRF non ricevuto dal dispositivo");
  const secretPayload=arubaPassword?JSON.stringify({v:2,otp_uri:otpURI.trim(),password:arubaPassword}):otpURI.trim();
  const encrypted=await encryptOTPWithPRF(prfBytes,prfSalt,secretPayload);
  let pubKeySPKI="";
  try{
    if(cred.response&&typeof cred.response.getPublicKey==="function"){
      const pkBytes=toBytes(cred.response.getPublicKey());
      if(pkBytes&&pkBytes.byteLength>0)pubKeySPKI=b64uEnc(pkBytes);
    }
  }catch{}
  let attObj="";
  try{
    const attBytes=toBytes(cred.response?.attestationObject);
    if(attBytes&&attBytes.byteLength>0)attObj=b64uEnc(attBytes);
  }catch{}
  return{id:b64uEnc(rawIdBytes),label:label||"Passkey",role:"signer",prf_salt:b64uEnc(prfSalt),encrypted_otp:encrypted,public_key_spki:pubKeySPKI,attestation_object:attObj};
}
async function createClientPasskey(userName,displayName,label){
  if(!window.PublicKeyCredential||!navigator.credentials)throw new Error("WebAuthn non supportato su questo browser");
  const challenge=crypto.getRandomValues(new Uint8Array(32));
  const userId=crypto.getRandomValues(new Uint8Array(16));
  const cred=await navigator.credentials.create({
    publicKey:{
      challenge,
      rp:{id:location.hostname,name:"Aruba Sign CSC"},
      user:{id:userId,name:userName,displayName:displayName||userName},
      pubKeyCredParams:[{type:"public-key",alg:-7},{type:"public-key",alg:-257}],
      authenticatorSelection:{residentKey:"preferred",userVerification:"required"},
      timeout:120000
    }
  });
  if(!cred)throw new Error("Registrazione Passkey annullata");
  const rawIdBytes=toBytes(cred.rawId)||(cred.id?b64uDec(cred.id):null);
  if(!rawIdBytes||!rawIdBytes.byteLength)throw new Error("ID credenziale Passkey non valido");
  let pubKeySPKI="";
  try{
    if(cred.response&&typeof cred.response.getPublicKey==="function"){
      const pkBytes=toBytes(cred.response.getPublicKey());
      if(pkBytes&&pkBytes.byteLength>0)pubKeySPKI=b64uEnc(pkBytes);
    }
  }catch{}
  let attObj="";
  try{
    const attBytes=toBytes(cred.response?.attestationObject);
    if(attBytes&&attBytes.byteLength>0)attObj=b64uEnc(attBytes);
  }catch{}
  if(!pubKeySPKI&&!attObj)throw new Error("Chiave pubblica Passkey non ricevuta dal dispositivo");
  return{id:b64uEnc(rawIdBytes),label:label||"Accesso Darkline",role:"client",public_key_spki:pubKeySPKI,attestation_object:attObj};
}
async function assertPasskeyAndComputeOTP(pk,onWait){
  if(!window.PublicKeyCredential||!navigator.credentials)throw new Error("WebAuthn non supportato su questo browser");
  const salt=b64uDec(pk.prf_salt);
  const challenge=crypto.getRandomValues(new Uint8Array(32));
  const assertion=await navigator.credentials.get({
    publicKey:{
      challenge,
      rpId:location.hostname,
      allowCredentials:[{type:"public-key",id:b64uDec(pk.id)}],
      userVerification:"required",
      timeout:120000,
      extensions:{prf:{eval:{first:salt}}}
    }
  });
  const prfBytes=toBytes(assertion?.getClientExtensionResults()?.prf?.results?.first);
  if(!prfBytes||prfBytes.byteLength<16)throw new Error("Chiave PRF non ricevuta dalla Passkey");
  let plain=await decryptOTPWithPRF(prfBytes,salt,pk.encrypted_otp);
  let otpURI=plain,password="";
  if(plain.startsWith("{")){
    const obj=JSON.parse(plain);
    otpURI=obj.otp_uri||"";
    password=obj.password||"";
  }
  plain="";
  const parsed=parseOtpAuth(otpURI);
  otpURI="";
  if(parsed.period>=10){
    const rem=parsed.period-(Math.floor(Date.now()/1000)%parsed.period);
    if(rem<4){
      if(onWait)onWait(rem);
      await new Promise(r=>setTimeout(r,(rem+1)*1000));
    }
  }
  const otp=await generateTOTP(parsed,Date.now());
  return{otp,password};
}

async function apiJSON(url,opts){
  const res=await fetch(url,opts);
  const data=await res.json().catch(()=>({}));
  if(!res.ok)throw new Error(data.error_description||data.error||("HTTP "+res.status));
  return data;
}

function renderCSCConfigCard(container,opts){
  const cscURL=(opts.cscURL||location.origin).replace(/\/+$/,"");
  const credID=opts.credentialID||"";
  const token=opts.bearerToken||"";
  container.innerHTML="";

  const makeCopyField=(label,value,isSecret)=>{
    const wrap=document.createElement("div");wrap.className="cfg-field";
    const lbl=document.createElement("div");lbl.className="cfg-lbl";lbl.textContent=label;
    const row=document.createElement("div");row.className="cfg-val-row";
    const val=document.createElement("div");val.className="cfg-val"+(isSecret?" secret":"");val.textContent=value;
    const btn=document.createElement("button");btn.type="button";btn.className="btn-copy";btn.textContent="Copia";
    btn.onclick=async()=>{
      try{
        await navigator.clipboard.writeText(value);
        const prev=btn.textContent;btn.textContent="Copiato ✓";
        setTimeout(()=>{btn.textContent=prev;},1500);
      }catch{showMsg("err","Impossibile copiare negli appunti.");}
    };
    row.appendChild(val);row.appendChild(btn);
    wrap.appendChild(lbl);wrap.appendChild(row);
    return wrap;
  };

  if(token){
    const h=document.createElement("h2");
    h.textContent="Credenziali CSC generate (mostrate una sola volta)";
    container.appendChild(h);
    const note=document.createElement("p");
    note.textContent="Salva subito il Bearer Token nel tuo client o in 1Password: non potrà essere mostrato di nuovo (potrai sempre generarne altri o revocarlo dalla tua Area Firmatario).";
    container.appendChild(note);
  }

  const card=document.createElement("div");
  card.className="cfg-card"+(token?" highlight":"");
  card.appendChild(makeCopyField("URL Server CSC",cscURL,false));
  card.appendChild(makeCopyField("OAuth2 Client ID (Browser PKCE)",opts.oauthClientID||"aruba-sign",false));
  if(credID)card.appendChild(makeCopyField("Credential ID",credID,false));
  if(token)card.appendChild(makeCopyField("Bearer Token / Client Secret",token,true));
  container.appendChild(card);

  const tabs=document.createElement("div");tabs.className="tabs";
  const tDark=document.createElement("button");tDark.type="button";tDark.className="tab active";tDark.textContent="Darkline (Mac / iOS)";
  const tGen=document.createElement("button");tGen.type="button";tGen.className="tab";tGen.textContent="Client CSC v2 generico";
  tabs.appendChild(tDark);tabs.appendChild(tGen);
  container.appendChild(tabs);

  const paneDark=document.createElement("div");paneDark.className="cfg-card";
  const olDark=document.createElement("ol");olDark.className="steps";
  const addStep=(parent,parts)=>{
    const li=document.createElement("li");
    for(const p of parts){
      if(typeof p==="string")li.appendChild(document.createTextNode(p));
      else{const el=document.createElement(p.tag);el.textContent=p.text;li.appendChild(el);}
    }
    parent.appendChild(li);
  };
  addStep(olDark,["In ",{tag:"b",text:"Darkline (v1.9.1+)"},", apri ",{tag:"b",text:"Impostazioni → Firma digitale / Provider CSC → Aggiungi provider"},"."]);
  addStep(olDark,[{tag:"b",text:"Server URL"},": incolla ",{tag:"code",text:cscURL},"."]);
  addStep(olDark,[{tag:"b",text:"Metodo consigliato — Browser (OAuth2 PKCE + Passkey, zero token da incollare)"},": scegli ",{tag:"b",text:"Browser"},", inserisci ",{tag:"b",text:"Client ID"}," ",{tag:"code",text:opts.oauthClientID||"aruba-sign"}," (lascia ",{tag:"b",text:"Client secret"}," vuoto) e clicca ",{tag:"b",text:"Sign in"}," → conferma nel browser con Passkey (Titolare o Delegato)."]);
  if(!opts.clientOnly){
    addStep(olDark,[{tag:"b",text:"Alternativa — Bearer Token"},": scegli ",{tag:"b",text:"Bearer Token"}," e incolla ",token?"il Bearer Token qui sopra":"uno dei tuoi Bearer Token"," (oppure ",{tag:"b",text:"OAuth2 client_credentials"}," con Client ID ",{tag:"code",text:credID||"aruba-sign"}," e Client Secret = Bearer Token)."]);
  }
  addStep(olDark,[{tag:"b",text:"Certificato / Credential ID"},": seleziona ",{tag:"code",text:credID||"il tuo username Aruba"}," (rilevato automaticamente)."]);
  addStep(olDark,[{tag:"b",text:"Firma"},": avvia la firma del PDF → il titolare tocca la notifica ",{tag:"b",text:"Sidetone"}," su iPhone → conferma con ",{tag:"b",text:"Face ID / Passkey Titolare"}," → Darkline completa la firma automaticamente."]);
  paneDark.appendChild(olDark);
  container.appendChild(paneDark);

  const paneGen=document.createElement("div");paneGen.className="cfg-card hidden";
  paneGen.appendChild(makeCopyField("Discovery endpoint (CSC v2.0)",cscURL+"/csc/v2/info",false));
  paneGen.appendChild(makeCopyField("OAuth2 Authorize URL (PKCE S256)",cscURL+"/oauth2/authorize",false));
  paneGen.appendChild(makeCopyField("OAuth2 Token URL",cscURL+"/oauth2/token",false));
  if(credID)paneGen.appendChild(makeCopyField("OAuth2 Client ID (oppure aruba-sign)",credID,false));
  const olGen=document.createElement("ol");olGen.className="steps";
  addStep(olGen,["Compatibile con ",{tag:"b",text:"ETSI TS 119 432 / CSC API v2.0"}," (es. ",{tag:"code",text:"pyHanko"},", firmatari PDF/CAdES CSC)."]);
  addStep(olGen,["Supporta ",{tag:"b",text:"OAuth 2.0 Authorization Code + PKCE (S256)"}," + ",{tag:"code",text:"refresh_token"},", ",{tag:"code",text:"client_credentials"}," e ",{tag:"code",text:"Authorization: Bearer <token>"},"."]);
  addStep(olGen,["Flusso asincrono OOB SCAL2: ",{tag:"code",text:"POST /csc/v2/credentials/authorize"}," → ",{tag:"code",text:"HTTP 202 {handle}"}," → polling su ",{tag:"code",text:"POST /csc/v2/credentials/authorizeCheck"}," → ",{tag:"code",text:"POST /csc/v2/signatures/signHash"},"."]);
  paneGen.appendChild(olGen);
  container.appendChild(paneGen);

  tDark.onclick=()=>{tDark.classList.add("active");tGen.classList.remove("active");paneDark.classList.remove("hidden");paneGen.classList.add("hidden");};
  tGen.onclick=()=>{tGen.classList.add("active");tDark.classList.remove("active");paneGen.classList.remove("hidden");paneDark.classList.add("hidden");};
}

// --- OOB Page ---
async function initOOB(){
  const tx=location.pathname.replace(/^\/oob\//,"").split("/")[0];
  let info;
  try{info=await apiJSON("/oob/"+encodeURIComponent(tx)+"/data");}
  catch(e){$("subtitle").textContent="Richiesta non disponibile";showMsg("err",e.message);return;}
  $("subtitle").textContent="Verifica i dettagli prima di autorizzare la firma.";
  const det=$("details");det.classList.remove("hidden");
  det.innerHTML="";
  const addRow=(k,v)=>{const d=document.createElement("div");const b=document.createElement("b");b.textContent=k+": ";d.appendChild(b);d.appendChild(document.createTextNode(v));det.appendChild(d);};
  addRow("Firmatario",info.display_name&&info.display_name!==info.credential_id?info.display_name+" ("+info.credential_id+")":info.credential_id);
  addRow("Impronte",String(info.num_signatures));
  if(info.description)addRow("Descrizione",info.description);
  addRow("SHA-256",(info.short_hashes||[]).join(", "));

  const pks=info.passkeys||[];
  if(pks.length>0){
    $("passkey-box").classList.remove("hidden");
    const sel=$("pk-select");
    pks.forEach((p,i)=>{const o=document.createElement("option");o.value=String(i);o.textContent=p.label||("Passkey "+(i+1));sel.appendChild(o);});
    if(pks.length>1){sel.classList.remove("hidden");$("pk-select-label").classList.remove("hidden");}
    $("btn-passkey").onclick=async()=>{
      $("btn-passkey").disabled=true;$("btn-deny").disabled=true;
      try{
        const pk=pks[parseInt(sel.value||"0",10)]||pks[0];
        showMsg("info","Conferma con Face ID / Passkey…");
        const res=await assertPasskeyAndComputeOTP(pk,rem=>showMsg("info","Attendo nuova finestra OTP ("+rem+"s)…"));
        await apiJSON("/oob/"+encodeURIComponent(tx)+"/approve",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({otp:res.otp,password:res.password})});
        showMsg("ok","Firma autorizzata ✓ — puoi tornare a Darkline.");
        $("passkey-box").classList.add("hidden");$("manual-box").classList.add("hidden");$("btn-deny").classList.add("hidden");
      }catch(e){showMsg("err",e.message||"Errore autorizzazione");$("btn-passkey").disabled=false;$("btn-deny").disabled=false;}
    };
  }
  const man=$("manual-box");man.classList.remove("hidden");
  if(info.needs_password)$("manual-pass-wrap").classList.remove("hidden");
  if(pks.length===0)man.open=true;
  $("btn-manual").onclick=async()=>{
    const otp=$("manual-otp").value.trim();
    const password=$("manual-pass")?$("manual-pass").value:"";
    $("btn-manual").disabled=true;
    try{
      await apiJSON("/oob/"+encodeURIComponent(tx)+"/approve",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({otp,password})});
      $("manual-otp").value="";if($("manual-pass"))$("manual-pass").value="";
      showMsg("ok","Firma autorizzata ✓ — puoi tornare a Darkline.");
      $("passkey-box").classList.add("hidden");man.classList.add("hidden");$("btn-deny").classList.add("hidden");
    }catch(e){showMsg("err",e.message);$("btn-manual").disabled=false;}
  };
  $("btn-deny").classList.remove("hidden");
  $("btn-deny").onclick=async()=>{
    $("btn-deny").disabled=true;
    try{
      await apiJSON("/oob/"+encodeURIComponent(tx)+"/deny",{method:"POST"});
      showMsg("err","Firma rifiutata.");
      $("passkey-box").classList.add("hidden");man.classList.add("hidden");$("btn-deny").classList.add("hidden");
    }catch(e){showMsg("err",e.message);$("btn-deny").disabled=false;}
  };
}

// --- OAuth2 PKCE Browser Authorize Page (/oauth2/authorize) ---
function initOAuthAuthorize(){
  const sp=new URLSearchParams(location.search);
  const clientID=sp.get("client_id")||"";
  const redirectURI=sp.get("redirect_uri")||"";
  const codeChallenge=sp.get("code_challenge")||"";
  const codeChallengeMethod=sp.get("code_challenge_method")||"";
  const state=sp.get("state")||"";
  const scope=sp.get("scope")||"service";

  const det=$("oauth-details");det.innerHTML="";
  const addRow=(k,v)=>{const d=document.createElement("div");const b=document.createElement("b");b.textContent=k+": ";d.appendChild(b);d.appendChild(document.createTextNode(v));det.appendChild(d);};
  addRow("Client ID",clientID);
  addRow("Scope",scope);
  try{const u=new URL(redirectURI);addRow("Callback locale",u.origin+u.pathname);}catch{}

  $("btn-oauth-deny").onclick=()=>{
    try{
      const u=new URL(redirectURI);
      if(u.protocol==="http:"&&(u.hostname==="127.0.0.1"||u.hostname==="localhost"||u.hostname==="[::1]")){
        u.searchParams.set("error","access_denied");
        if(state)u.searchParams.set("state",state);
        location.replace(u.toString());
        return;
      }
    }catch{}
    showMsg("err","Autorizzazione annullata. Puoi chiudere questa scheda.");
  };

  $("btn-oauth-allow").onclick=async()=>{
    if(!window.PublicKeyCredential||!navigator.credentials){showMsg("err","WebAuthn non supportato su questo browser.");return;}
    $("btn-oauth-allow").disabled=true;$("btn-oauth-deny").disabled=true;
    try{
      showMsg("info","Conferma accesso con Face ID / 1Password…");
      const targetCred=$("oauth-cred-id").value.trim();
      const begin=await apiJSON("/oauth2/authorize/begin",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({credential_id:targetCred})});
      const pkOpts={
        challenge:b64uDec(begin.challenge),
        rpId:begin.rp_id||location.hostname,
        userVerification:"required",
        timeout:120000
      };
      if(begin.allow_credentials&&begin.allow_credentials.length){
        pkOpts.allowCredentials=begin.allow_credentials.map(id=>({type:"public-key",id:b64uDec(id)}));
      }
      const assertion=await navigator.credentials.get({publicKey:pkOpts});
      if(!assertion)throw new Error("Accesso Passkey annullato");
      const rawIdBytes=toBytes(assertion.rawId)||(assertion.id?b64uDec(assertion.id):null);
      const cdBytes=toBytes(assertion.response?.clientDataJSON);
      const adBytes=toBytes(assertion.response?.authenticatorData);
      const sigBytes=toBytes(assertion.response?.signature);
      if(!rawIdBytes||!cdBytes||!adBytes||!sigBytes)throw new Error("Risposta WebAuthn incompleta dal dispositivo");
      const res=await apiJSON("/oauth2/authorize/finish",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({
          challenge:begin.challenge,
          credential_id:b64uEnc(rawIdBytes),
          client_data_json:b64uEnc(cdBytes),
          authenticator_data:b64uEnc(adBytes),
          signature:b64uEnc(sigBytes),
          client_id:clientID,
          redirect_uri:redirectURI,
          code_challenge:codeChallenge,
          code_challenge_method:codeChallengeMethod,
          state,
          scope
        })
      });
      showMsg("ok","Accesso autorizzato ✓ Reindirizzamento a Darkline…");
      location.replace(res.redirect_url);
    }catch(e){
      showMsg("err",e.message||"Errore autorizzazione Passkey");
      $("btn-oauth-allow").disabled=false;$("btn-oauth-deny").disabled=false;
    }
  };
}

// --- Enrollment Page ---
async function initEnroll(){
  const inv=location.pathname.replace(/^\/enroll\//,"").split("/")[0];
  let info;
  try{info=await apiJSON("/enroll/"+encodeURIComponent(inv)+"/info");}
  catch(e){$("subtitle").textContent="Invito non valido";showMsg("err",e.message);return;}

  if(info.mode==="add_client_passkey"){
    $("title").textContent="Accesso Darkline per "+info.target_credential_id;
    $("subtitle").textContent="Registra una Passkey solo-login (delegato o secondo dispositivo).";
    if(info.label)$("client-pk-label").value=info.label;
    $("client-pk-wrap").classList.remove("hidden");
    $("btn-enroll-client-pk").onclick=async()=>{
      $("btn-enroll-client-pk").disabled=true;
      try{
        showMsg("info","Registra la Passkey con Face ID / 1Password…");
        const pk=await createClientPasskey(info.target_credential_id+" (Darkline)",info.target_credential_id,$("client-pk-label").value.trim());
        const res=await apiJSON("/enroll/"+encodeURIComponent(inv)+"/complete",{
          method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({passkey:pk})
        });
        $("client-pk-wrap").classList.add("hidden");
        $("done-wrap").classList.remove("hidden");
        $("done-portal-link").classList.add("hidden");
        renderCSCConfigCard($("done-box"),{cscURL:res.csc_url,credentialID:res.credential_id,clientOnly:true});
        showMsg("ok","Passkey di accesso Darkline registrata ✓ Ora usa Browser (OAuth2 PKCE) su Darkline.");
      }catch(e){showMsg("err",e.message);$("btn-enroll-client-pk").disabled=false;}
    };
    return;
  }

  $("form-wrap").classList.remove("hidden");
  const isAddPK=info.mode==="add_passkey";
  if(isAddPK){
    $("title").textContent="Aggiungi Passkey Titolare per "+info.target_credential_id;
    $("subtitle").textContent="Cifra password e URI otpauth://totp/... con Face ID / Passkey.";
    $("user-fields").classList.add("hidden");
    $("btn-enroll-nopk").classList.add("hidden");
  }else{
    $("subtitle").textContent="Configura il tuo account firma remota Aruba e registra una Passkey (opzionale).";
  }

  const submit=async(withPasskey)=>{
    $("btn-enroll-pk").disabled=true;$("btn-enroll-nopk").disabled=true;
    try{
      let passkey=null;
      const otpURI=$("otp-uri").value.trim();
      const arubaPass=$("aruba-pass").value;
      if(!arubaPass)throw new Error("Inserisci la password firma remota Aruba");
      if(withPasskey){
        if(!otpURI)throw new Error("Inserisci l'URI otpauth://totp/... per registrare la Passkey PRF");
        const uName=isAddPK?info.target_credential_id:$("aruba-user").value.trim();
        if(!uName)throw new Error("Inserisci prima lo username Aruba");
        showMsg("info","Registra la Passkey con Face ID…");
        passkey=await createPasskeyAndEncryptOTP(uName,$("display-name").value.trim()||uName,$("pk-label").value.trim(),otpURI,arubaPass);
        $("otp-uri").value="";
      }
      const payload=isAddPK?{passkey}:{
        aruba_username:$("aruba-user").value.trim(),
        aruba_password:arubaPass,
        display_name:$("display-name").value.trim(),
        aruba_certificate:$("aruba-cert").value.trim(),
        sidetone_token:$("st-token").value.trim(),
        sidetone_device_ids:$("st-devices").value.split(",").map(s=>s.trim()).filter(Boolean),
        passkey
      };
      showMsg("info","Verifica credenziali con Aruba e salvataggio…");
      const res=await apiJSON("/enroll/"+encodeURIComponent(inv)+"/complete",{
        method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)
      });
      $("aruba-pass").value="";$("st-token").value="";
      $("form-wrap").classList.add("hidden");
      if(res.bearer_token){
        $("done-wrap").classList.remove("hidden");
        renderCSCConfigCard($("done-box"),{cscURL:res.csc_url,credentialID:res.credential_id,bearerToken:res.bearer_token});
      }
      showMsg("ok",isAddPK?"Passkey aggiunta ✓":"Firmatario registrato ✓ Segui le istruzioni qui sopra per collegare Darkline o il tuo client CSC.");
    }catch(e){showMsg("err",e.message);$("btn-enroll-pk").disabled=false;$("btn-enroll-nopk").disabled=false;}
  };
  $("btn-enroll-pk").onclick=()=>submit(true);
  $("btn-enroll-nopk").onclick=()=>submit(false);
}

// --- Admin Page ---
function initAdmin(){
  const KEY="aruba_csc_admin_tok";
  const headers=()=>({"Content-Type":"application/json","Authorization":"Bearer "+(sessionStorage.getItem(KEY)||"")});
  async function loadUsers(){
    const data=await apiJSON("/admin/api/users",{headers:headers()});
    $("login-box").classList.add("hidden");$("panel").classList.remove("hidden");
    const list=$("users-list");list.innerHTML="";
    if(!data.users||!data.users.length){list.innerHTML="<p>Nessun firmatario registrato.</p>";return;}
    for(const u of data.users){
      const row=document.createElement("div");row.className="row";
      const h=document.createElement("div");
      const b=document.createElement("b");b.textContent=u.credential_id+(u.display_name?" ("+u.display_name+")":"");
      h.appendChild(b);row.appendChild(h);
      const meta=document.createElement("p");
      meta.textContent="Passkey: "+u.passkeys.length+(u.zero_knowledge_password?" (zero-knowledge password+OTP)":"")+" · Token Darkline: "+u.tokens.length+(u.has_custom_sidetone?" · Sidetone dedicato":" · Sidetone default");
      row.appendChild(meta);
      const bPK=document.createElement("button");bPK.className="btn-ghost btn-sm";bPK.textContent="+ Invito Passkey";
      bPK.onclick=async()=>{
        try{
          const inv=await apiJSON("/admin/api/invites",{method:"POST",headers:headers(),body:JSON.stringify({target_credential_id:u.credential_id})});
          $("invite-out").classList.remove("hidden");$("invite-url").textContent=inv.enroll_url;
          showMsg("ok","Link invito Passkey pronto per "+u.credential_id);
        }catch(e){showMsg("err",e.message);}
      };
      const bTok=document.createElement("button");bTok.className="btn-ghost btn-sm";bTok.textContent="+ Token Darkline";
      bTok.onclick=async()=>{
        const lbl=prompt("Nome dispositivo (es. Darkline iPhone)","Darkline")||"Darkline";
        try{
          const res=await apiJSON("/admin/api/users/"+encodeURIComponent(u.credential_id)+"/tokens",{method:"POST",headers:headers(),body:JSON.stringify({label:lbl})});
          $("invite-out").classList.remove("hidden");$("invite-url").textContent="Bearer Token ("+u.credential_id+"): "+res.bearer_token;
          showMsg("ok","Nuovo token creato (mostrato una sola volta).");await loadUsers();
        }catch(e){showMsg("err",e.message);}
      };
      const bDel=document.createElement("button");bDel.className="btn-danger btn-sm";bDel.textContent="Rimuovi";
      bDel.onclick=async()=>{
        if(!confirm("Rimuovere il firmatario "+u.credential_id+"?"))return;
        try{await apiJSON("/admin/api/users/"+encodeURIComponent(u.credential_id),{method:"DELETE",headers:headers()});await loadUsers();showMsg("ok","Firmatario rimosso.");}
        catch(e){showMsg("err",e.message);}
      };
      row.appendChild(bPK);row.appendChild(bTok);row.appendChild(bDel);
      list.appendChild(row);
    }
  }
  $("btn-login").onclick=async()=>{
    sessionStorage.setItem(KEY,$("admin-token").value.trim());$("admin-token").value="";
    try{await loadUsers();showMsg("ok","Accesso effettuato.");}catch(e){sessionStorage.removeItem(KEY);showMsg("err",e.message);}
  };
  $("btn-new-invite").onclick=async()=>{
    try{
      const inv=await apiJSON("/admin/api/invites",{method:"POST",headers:headers(),body:"{}"});
      $("invite-out").classList.remove("hidden");$("invite-url").textContent=inv.enroll_url;
      showMsg("ok","Link invito monouso creato (valido 15 minuti).");
    }catch(e){showMsg("err",e.message);}
  };
  $("btn-copy-invite").onclick=async()=>{await navigator.clipboard.writeText($("invite-url").textContent);showMsg("ok","Copiato negli appunti.");};
  $("btn-logout").onclick=()=>{sessionStorage.removeItem(KEY);location.reload();};
  if(sessionStorage.getItem(KEY))loadUsers().catch(()=>sessionStorage.removeItem(KEY));
}

// --- Signer Self-Service Portal (/) ---
function initSigner(){
  const KEY="aruba_csc_signer_sess";
  let currentProfile=null;
  const headers=()=>({"Content-Type":"application/json","Authorization":"Bearer "+(sessionStorage.getItem(KEY)||"")});

  function renderProfile(data){
    currentProfile=data;
    const u=data.user;
    $("login-box").classList.add("hidden");
    $("panel").classList.remove("hidden");
    $("subtitle").textContent="Area personale firmatario — "+(u.display_name||u.credential_id);

    const kv=$("profile-kv");kv.innerHTML="";
    const addRow=(k,v)=>{const d=document.createElement("div");const b=document.createElement("b");b.textContent=k+": ";d.appendChild(b);d.appendChild(document.createTextNode(v));kv.appendChild(d);};
    addRow("Credential ID",u.credential_id);
    if(data.csc_url)addRow("URL CSC",data.csc_url);
    addRow("Sicurezza credenziali",u.zero_knowledge_password?"Zero-knowledge (password + TOTP cifrati solo nella Passkey)":"Password cifrata nel vault server");
    if(data.certificate){
      if(data.certificate.subject)addRow("Certificato",data.certificate.subject);
      if(data.certificate.not_after)addRow("Scadenza certificato",new Date(data.certificate.not_after).toLocaleDateString("it-IT"));
    }

    // Tokens
    const tList=$("tokens-list");tList.innerHTML="";
    if(!u.tokens||!u.tokens.length){
      tList.innerHTML="<p>Nessun Bearer Token attivo. Generane uno per configurare Darkline.</p>";
    }else{
      for(const t of u.tokens){
        const row=document.createElement("div");row.className="row flex";
        const info=document.createElement("div");
        const b=document.createElement("b");b.textContent=t.label||"Darkline";info.appendChild(b);
        const sub=document.createElement("div");sub.style.fontSize="12px";sub.style.color="var(--muted)";
        sub.textContent=t.id+" · creato il "+new Date(t.created_at).toLocaleDateString("it-IT");
        info.appendChild(sub);row.appendChild(info);
        const btn=document.createElement("button");btn.className="btn-danger btn-sm";btn.textContent="Revoca";
        btn.onclick=async()=>{
          if(!confirm("Revocare il token \""+(t.label||t.id)+"\"? Darkline su quel dispositivo dovrà essere riconfigurato."))return;
          try{await apiJSON("/me/api/tokens/"+encodeURIComponent(t.id),{method:"DELETE",headers:headers()});showMsg("ok","Token revocato.");await loadProfile();}
          catch(e){showMsg("err",e.message);}
        };
        row.appendChild(btn);tList.appendChild(row);
      }
    }

    // Passkeys split into Titolare (signer) vs Accesso Darkline / Delegati (client)
    const signerPKs=(u.passkeys||[]).filter(pk=>pk.role!=="client");
    const clientPKs=(u.passkeys||[]).filter(pk=>pk.role==="client");

    const sList=$("signer-pks-list");sList.innerHTML="";
    let hasLoginPK=false;
    if(!signerPKs.length){
      sList.innerHTML="<p>Nessuna Passkey Titolare registrata.</p>";
    }else{
      for(const pk of signerPKs){
        if(pk.can_login)hasLoginPK=true;
        const row=document.createElement("div");row.className="row flex";
        const info=document.createElement("div");
        const b=document.createElement("b");b.textContent=pk.label||"Passkey Titolare";info.appendChild(b);
        const badge=document.createElement("span");badge.className="badge "+(pk.can_login?"ok":"warn");
        badge.textContent=pk.can_login?"Login + Firma":"Solo firma (legacy)";
        info.appendChild(badge);
        const sub=document.createElement("div");sub.style.fontSize="12px";sub.style.color="var(--muted)";
        sub.textContent="registrata il "+new Date(pk.created_at).toLocaleDateString("it-IT");
        info.appendChild(sub);row.appendChild(info);
        const btn=document.createElement("button");btn.className="btn-danger btn-sm";btn.textContent="Rimuovi";
        btn.onclick=async()=>{
          if(signerPKs.length===1&&u.zero_knowledge_password&&!confirm("È la tua ultima Passkey Titolare zero-knowledge: rimuovendola dovrai inserire manualmente password e OTP finché non ne registri un'altra. Continuare?"))return;
          else if((signerPKs.length>1||!u.zero_knowledge_password)&&!confirm("Rimuovere la Passkey Titolare \""+(pk.label||pk.id)+"\"?"))return;
          try{await apiJSON("/me/api/passkeys/"+encodeURIComponent(pk.id),{method:"DELETE",headers:headers()});showMsg("ok","Passkey rimossa.");await loadProfile();}
          catch(e){showMsg("err",e.message);}
        };
        row.appendChild(btn);sList.appendChild(row);
      }
    }
    if(!hasLoginPK)$("add-pk-details").open=true;

    const cList=$("client-pks-list");cList.innerHTML="";
    if(!clientPKs.length){
      cList.innerHTML="<p>Nessuna Passkey delegata / solo login Darkline registrata.</p>";
    }else{
      for(const pk of clientPKs){
        const row=document.createElement("div");row.className="row flex";
        const info=document.createElement("div");
        const b=document.createElement("b");b.textContent=pk.label||"Accesso Darkline";info.appendChild(b);
        const badge=document.createElement("span");badge.className="badge";
        badge.textContent="Solo accesso client";
        info.appendChild(badge);
        const sub=document.createElement("div");sub.style.fontSize="12px";sub.style.color="var(--muted)";
        sub.textContent="registrata il "+new Date(pk.created_at).toLocaleDateString("it-IT");
        info.appendChild(sub);row.appendChild(info);
        const btn=document.createElement("button");btn.className="btn-danger btn-sm";btn.textContent="Revoca";
        btn.onclick=async()=>{
          if(!confirm("Revocare la Passkey client \""+(pk.label||pk.id)+"\"? Le sessioni OAuth2 Darkline associate verranno terminate immediatamente."))return;
          try{await apiJSON("/me/api/passkeys/"+encodeURIComponent(pk.id),{method:"DELETE",headers:headers()});showMsg("ok","Accesso delegato revocato immediatamente.");await loadProfile();}
          catch(e){showMsg("err",e.message);}
        };
        row.appendChild(btn);cList.appendChild(row);
      }
    }

    // Sidetone
    $("st-status").textContent=(u.has_custom_sidetone?"Servizio Sidetone dedicato configurato":"Servizio Sidetone predefinito del server")+(u.sidetone_device_ids&&u.sidetone_device_ids.length?" · Device: "+u.sidetone_device_ids.join(", "):" · Tutti i dispositivi");
    $("me-st-devices").value=(u.sidetone_device_ids||[]).join(", ");
    $("btn-st-test").disabled=!data.sidetone_configured;

    // Setup guide (Darkline + generic CSC v2)
    renderCSCConfigCard($("guide-box"),{cscURL:data.csc_url,credentialID:u.credential_id});
  }

  async function loadProfile(){
    const data=await apiJSON("/me/api/profile",{headers:headers()});
    renderProfile(data);
  }

  $("btn-pk-login").onclick=async()=>{
    if(!window.PublicKeyCredential||!navigator.credentials){showMsg("err","WebAuthn non supportato su questo browser.");return;}
    $("btn-pk-login").disabled=true;
    try{
      showMsg("info","Avvio accesso con Passkey…");
      const targetCred=$("login-cred-id").value.trim();
      const begin=await apiJSON("/me/auth/begin",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({credential_id:targetCred})});
      const pkOpts={
        challenge:b64uDec(begin.challenge),
        rpId:begin.rp_id||location.hostname,
        userVerification:"required",
        timeout:120000
      };
      if(begin.allow_credentials&&begin.allow_credentials.length){
        pkOpts.allowCredentials=begin.allow_credentials.map(id=>({type:"public-key",id:b64uDec(id)}));
      }
      const assertion=await navigator.credentials.get({publicKey:pkOpts});
      if(!assertion)throw new Error("Accesso Passkey annullato");
      const rawIdBytes=toBytes(assertion.rawId)||(assertion.id?b64uDec(assertion.id):null);
      const cdBytes=toBytes(assertion.response?.clientDataJSON);
      const adBytes=toBytes(assertion.response?.authenticatorData);
      const sigBytes=toBytes(assertion.response?.signature);
      if(!rawIdBytes||!cdBytes||!adBytes||!sigBytes)throw new Error("Risposta WebAuthn incompleta dal dispositivo");
      const res=await apiJSON("/me/auth/finish",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({
          challenge:begin.challenge,
          credential_id:b64uEnc(rawIdBytes),
          client_data_json:b64uEnc(cdBytes),
          authenticator_data:b64uEnc(adBytes),
          signature:b64uEnc(sigBytes)
        })
      });
      sessionStorage.setItem(KEY,res.session_token);
      await loadProfile();
      showMsg("ok","Accesso effettuato con Passkey ✓");
    }catch(e){
      showMsg("err",e.message||"Errore accesso Passkey");
    }finally{$("btn-pk-login").disabled=false;}
  };

  $("btn-new-tok").onclick=async()=>{
    const lbl=$("new-tok-label").value.trim()||"Darkline";
    $("btn-new-tok").disabled=true;
    try{
      const res=await apiJSON("/me/api/tokens",{method:"POST",headers:headers(),body:JSON.stringify({label:lbl})});
      $("new-tok-out").classList.remove("hidden");
      renderCSCConfigCard($("new-tok-out"),{cscURL:res.csc_url,credentialID:res.credential_id,bearerToken:res.bearer_token});
      showMsg("ok","Nuovo Bearer Token creato (mostrato una sola volta).");
      await loadProfile();
    }catch(e){showMsg("err",e.message);}
    finally{$("btn-new-tok").disabled=false;}
  };

  $("btn-add-pk").onclick=async()=>{
    const pw=$("me-aruba-pass").value;
    const otpURI=$("me-otp-uri").value.trim();
    const label=$("me-pk-label").value.trim()||"Passkey";
    if(!pw||!otpURI){showMsg("err","Inserisci sia la password Aruba sia l'URI otpauth://totp/...");return;}
    $("btn-add-pk").disabled=true;
    try{
      const u=currentProfile.user;
      showMsg("info","Registra la Passkey con Face ID / 1Password…");
      const pk=await createPasskeyAndEncryptOTP(u.credential_id,u.display_name||u.credential_id,label,otpURI,pw);
      $("me-aruba-pass").value="";$("me-otp-uri").value="";
      await apiJSON("/me/api/passkeys",{method:"POST",headers:headers(),body:JSON.stringify({passkey:pk})});
      $("add-pk-details").open=false;
      await loadProfile();
      showMsg("ok","Passkey Titolare aggiunta ✓ Ora puoi usarla anche per accedere a questa pagina.");
    }catch(e){showMsg("err",e.message);}
    finally{$("btn-add-pk").disabled=false;}
  };

  $("btn-add-client-pk").onclick=async()=>{
    const label=$("me-client-pk-label").value.trim()||"Darkline";
    $("btn-add-client-pk").disabled=true;
    try{
      const u=currentProfile.user;
      showMsg("info","Registra la Passkey solo-login con Face ID / 1Password…");
      const pk=await createClientPasskey(u.credential_id+" (Darkline)",u.display_name||u.credential_id,label);
      await apiJSON("/me/api/passkeys",{method:"POST",headers:headers(),body:JSON.stringify({passkey:pk})});
      await loadProfile();
      showMsg("ok","Passkey di accesso Darkline registrata ✓ (solo login, nessuna firma).");
    }catch(e){showMsg("err",e.message);}
    finally{$("btn-add-client-pk").disabled=false;}
  };

  $("btn-new-client-invite").onclick=async()=>{
    const label=$("me-client-pk-label").value.trim()||"Delegato Darkline";
    $("btn-new-client-invite").disabled=true;
    try{
      const inv=await apiJSON("/me/api/client-invites",{method:"POST",headers:headers(),body:JSON.stringify({label})});
      $("client-invite-out").classList.remove("hidden");
      $("client-invite-url").textContent=inv.enroll_url;
      showMsg("ok","Link invito delegato pronto (monouso, valido 15 min).");
    }catch(e){showMsg("err",e.message);}
    finally{$("btn-new-client-invite").disabled=false;}
  };

  $("btn-copy-client-invite").onclick=async()=>{
    try{await navigator.clipboard.writeText($("client-invite-url").textContent);showMsg("ok","Link invito copiato negli appunti.");}
    catch{showMsg("err","Impossibile copiare negli appunti.");}
  };

  $("btn-st-test").onclick=async()=>{
    $("btn-st-test").disabled=true;
    try{
      const res=await apiJSON("/me/api/sidetone/test",{method:"POST",headers:headers()});
      showMsg("ok","Notifica di test inviata ("+res.delivered+" dispositiv"+(res.delivered===1?"o":"i")+").");
    }catch(e){showMsg("err",e.message);}
    finally{$("btn-st-test").disabled=false;}
  };

  $("btn-st-save").onclick=async()=>{
    $("btn-st-save").disabled=true;
    try{
      const devs=$("me-st-devices").value.split(",").map(s=>s.trim()).filter(Boolean);
      const tok=$("me-st-token").value.trim();
      await apiJSON("/me/api/sidetone",{method:"PATCH",headers:headers(),body:JSON.stringify({sidetone_token:tok,sidetone_device_ids:devs})});
      $("me-st-token").value="";
      await loadProfile();
      showMsg("ok","Impostazioni Sidetone aggiornate.");
    }catch(e){showMsg("err",e.message);}
    finally{$("btn-st-save").disabled=false;}
  };

  $("btn-st-reset").onclick=async()=>{
    if(!confirm("Rimuovere il token Sidetone dedicato e tornare al servizio predefinito del server?"))return;
    try{
      await apiJSON("/me/api/sidetone",{method:"PATCH",headers:headers(),body:JSON.stringify({clear_token:true,sidetone_device_ids:[]})});
      await loadProfile();
      showMsg("ok","Ripristinato il servizio Sidetone predefinito.");
    }catch(e){showMsg("err",e.message);}
  };

  $("btn-me-logout").onclick=async()=>{
    try{await fetch("/me/auth/logout",{method:"POST",headers:headers()});}catch{}
    sessionStorage.removeItem(KEY);location.reload();
  };

  if(sessionStorage.getItem(KEY))loadProfile().catch(()=>sessionStorage.removeItem(KEY));
}

const page=document.body.dataset.page;
if(page==="oob")initOOB();
else if(page==="enroll")initEnroll();
else if(page==="admin")initAdmin();
else if(page==="signer")initSigner();
else if(page==="oauth_authorize")initOAuthAuthorize();
})();
`
