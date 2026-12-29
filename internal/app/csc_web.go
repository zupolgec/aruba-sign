package app

import (
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"net/http"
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
			passkeys = u.Passkeys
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
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"mode":                 ternaryStr(inv.TargetCredID == "", "new_user", "add_passkey"),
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

	// Validate optional Passkey PRF payload shape (never plaintext otpauth://!).
	if req.Passkey != nil {
		if err := validateVaultPasskeyInput(*req.Passkey); err != nil {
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
		writeCSCJSON(w, http.StatusOK, map[string]any{
			"ok":   true,
			"mode": "add_passkey",
			"user": summary,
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

func validateVaultPasskeyInput(pk VaultPasskey) error {
	if len(pk.ID) < 8 || len(pk.ID) > 512 {
		return fail(2, "passkey", "credential ID passkey non valido")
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
.secret-box{background:#090d12;border:1px solid var(--accent);border-radius:10px;padding:12px;margin:10px 0;font-family:ui-monospace,monospace;font-size:12px;word-break:break-all;user-select:all}
`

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
<div id="done-wrap" class="hidden">
  <h2>Configurazione Darkline (mostrata una sola volta)</h2>
  <div id="done-box" class="secret-box"></div>
  <button id="btn-copy-tok" class="btn-primary">Copia Bearer Token</button>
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
  return{id:b64uEnc(rawIdBytes),label:label||"Passkey",prf_salt:b64uEnc(prfSalt),encrypted_otp:encrypted};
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

// --- Enrollment Page ---
async function initEnroll(){
  const inv=location.pathname.replace(/^\/enroll\//,"").split("/")[0];
  let info;
  try{info=await apiJSON("/enroll/"+encodeURIComponent(inv)+"/info");}
  catch(e){$("subtitle").textContent="Invito non valido";showMsg("err",e.message);return;}
  $("form-wrap").classList.remove("hidden");
  const isAddPK=info.mode==="add_passkey";
  if(isAddPK){
    $("title").textContent="Aggiungi Passkey per "+info.target_credential_id;
    $("subtitle").textContent="Cifra il tuo URI otpauth://totp/... con Face ID / Passkey.";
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
        $("done-box").textContent="URL CSC: "+res.csc_url+"\nCredential ID: "+res.credential_id+"\nBearer Token / Client Secret: "+res.bearer_token;
        $("btn-copy-tok").onclick=async()=>{await navigator.clipboard.writeText(res.bearer_token);showMsg("ok","Bearer token copiato.");};
      }
      showMsg("ok",isAddPK?"Passkey aggiunta ✓":"Firmatario registrato ✓ Configura Darkline con il token sopra.");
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

const page=document.body.dataset.page;
if(page==="oob")initOOB();
else if(page==="enroll")initEnroll();
else if(page==="admin")initAdmin();
})();
`
