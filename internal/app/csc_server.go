package app

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CSCServerConfig controls the local CSC API v2 bridge server.
type CSCServerConfig struct {
	BaseURL        string
	Token          string
	OAuthClientID  string
	OnlyProfile    string // when set, expose only this profile
	OTPMode        string // "any" (default), "auto", or "explicit"
	SADTTL         time.Duration
	CertCacheTTL   time.Duration
	Now            func() time.Time
	LogErr         func(string) // sanitized operational warnings (never secrets)
}

// CSCServer implements the local Cloud Signature Consortium (CSC) API v2.0.0.0
// bridge backed by Aruba ARSS SignHash.
type CSCServer struct {
	cli        *CLI
	cfg        CSCServerConfig
	tokens     *authTokenStore
	sads       *sadStore
	certCache  *CertCache
	mux        *http.ServeMux
	now        func() time.Time

	signMu       sync.Mutex
	profileLocks map[string]*sync.Mutex
	lastOTPs     map[string]string
}

// NewCSCServer creates a CSC API v2 server reusing CLI's config, vault, OTP
// window protection, SOAP client factory, and revocation/AIA fetcher.
func NewCSCServer(cli *CLI, cfg CSCServerConfig) (*CSCServer, error) {
	if cfg.Token == "" {
		return nil, fail(2, "token", "il server CSC richiede un token di autenticazione")
	}
	if cfg.OTPMode == "" {
		cfg.OTPMode = "any"
	}
	if cfg.OTPMode != "any" && cfg.OTPMode != "auto" && cfg.OTPMode != "explicit" {
		return nil, fail(2, "otp_mode", "valore non valido per --otp-mode: usare any, auto oppure explicit")
	}
	if cfg.SADTTL == 0 {
		cfg.SADTTL = cscDefaultSADTTL
	}
	if cfg.SADTTL < cscMinSADTTL || cfg.SADTTL > cscMaxSADTTL {
		return nil, fail(2, "sad_ttl", "valore non valido per --sad-ttl: consentito tra 10s e 5m")
	}
	if cfg.OAuthClientID == "" {
		cfg.OAuthClientID = cscDefaultOAuthClientID
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	s := &CSCServer{
		cli:          cli,
		cfg:          cfg,
		tokens:       newAuthTokenStore(cfg.Token, cfg.OAuthClientID, now),
		sads:         newSADStore(now),
		certCache:    NewCertCache(cfg.CertCacheTTL),
		now:          now,
		profileLocks: map[string]*sync.Mutex{},
		lastOTPs:     map[string]string{},
	}
	s.certCache.now = now

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2/token", s.handleOAuthToken)
	mux.HandleFunc("/csc/v2/info", s.handleInfo)
	mux.HandleFunc("/csc/v2/credentials/list", s.requireBearer(s.handleCredentialsList))
	mux.HandleFunc("/csc/v2/credentials/info", s.requireBearer(s.handleCredentialsInfo))
	mux.HandleFunc("/csc/v2/credentials/authorize", s.requireBearer(s.handleCredentialsAuthorize))
	mux.HandleFunc("/csc/v2/signatures/signHash", s.requireBearer(s.handleSignHash))
	s.mux = mux
	return s, nil
}

// SetBaseURL updates the advertised base URL once the listener address is bound
// (for example when --listen 127.0.0.1:0 picks an ephemeral port).
func (s *CSCServer) SetBaseURL(u string) {
	s.cfg.BaseURL = strings.TrimRight(u, "/")
}

func (s *CSCServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// ExposedProfiles returns the sorted list of signing profile names exposed as
// CSC credentials. TSA-only and store=none profiles are excluded.
func (s *CSCServer) ExposedProfiles() ([]string, map[string]Profile, error) {
	_, cfg, err := s.cli.config()
	if err != nil {
		return nil, nil, err
	}
	if s.cfg.OnlyProfile != "" {
		p, ok := cfg.Profiles[s.cfg.OnlyProfile]
		if !ok {
			return nil, nil, fail(2, "profile", "profilo non configurato: "+s.cfg.OnlyProfile)
		}
		if p.Store == "none" {
			return nil, nil, fail(2, "profile", "il profilo selezionato non contiene credenziali di firma (store=none)")
		}
		return []string{s.cfg.OnlyProfile}, map[string]Profile{s.cfg.OnlyProfile: p}, nil
	}
	profiles := map[string]Profile{}
	var names []string
	for name, p := range cfg.Profiles {
		if p.Store == "none" {
			continue
		}
		profiles[name] = p
		names = append(names, name)
	}
	slices.Sort(names)
	return names, profiles, nil
}

// Prefetch warms the public certificate cache for every exposed profile without
// generating any OTP.
func (s *CSCServer) Prefetch(ctx context.Context) error {
	names, profiles, err := s.ExposedProfiles()
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := s.getCertificate(ctx, name, profiles[name]); err != nil {
			return err
		}
	}
	return nil
}

func (s *CSCServer) profileMutex(name string) *sync.Mutex {
	s.signMu.Lock()
	defer s.signMu.Unlock()
	m, ok := s.profileLocks[name]
	if !ok {
		m = &sync.Mutex{}
		s.profileLocks[name] = m
	}
	return m
}

func (s *CSCServer) requireMethodPost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCSCError(w, http.StatusMethodNotAllowed, "invalid_request", "metodo HTTP non consentito: usare POST")
		return false
	}
	return true
}

func (s *CSCServer) requireBearer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.requireMethodPost(w, r) {
			return
		}
		auth := r.Header.Get("Authorization")
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !s.tokens.validateBearer(strings.TrimSpace(parts[1])) {
			writeCSCError(w, http.StatusUnauthorized, "invalid_token", "token Bearer mancante o non valido")
			return
		}
		next(w, r)
	}
}

func (s *CSCServer) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if !s.requireMethodPost(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, cscMaxBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "corpo form OAuth2 non valido")
		return
	}
	grantType := r.PostForm.Get("grant_type")
	if grantType == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro grant_type obbligatorio")
		return
	}
	if grantType != "client_credentials" {
		writeCSCError(w, http.StatusBadRequest, "unsupported_grant_type", "solo grant_type=client_credentials è supportato")
		return
	}
	clientID, clientSecret, hasBasic := r.BasicAuth()
	if hasBasic {
		// RFC 6749 §2.3.1: Basic credentials may be application/x-www-form-urlencoded.
		if decoded, err := url.QueryUnescape(clientID); err == nil {
			clientID = decoded
		}
		if decoded, err := url.QueryUnescape(clientSecret); err == nil {
			clientSecret = decoded
		}
	} else {
		clientID = r.PostForm.Get("client_id")
		clientSecret = r.PostForm.Get("client_secret")
	}
	if !s.tokens.validateClient(clientID, clientSecret) {
		w.Header().Set("WWW-Authenticate", `Basic realm="aruba-sign-csc"`)
		writeCSCError(w, http.StatusUnauthorized, "invalid_client", "credenziali client OAuth2 non valide")
		return
	}
	tok, expiresIn, err := s.tokens.issueOAuthToken(cscOAuthTokenTTL)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile emettere il token OAuth2")
		return
	}
	writeCSCJSON(w, http.StatusOK, cscOAuthTokenResponse{
		AccessToken: tok,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		Scope:       "service",
	})
}

func (s *CSCServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	if !s.requireMethodPost(w, r) {
		return
	}
	var req cscInfoRequest
	if err := decodeCSCJSON(w, r, true, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	lang := "it-IT"
	if strings.HasPrefix(strings.ToLower(req.Lang), "en") {
		lang = "en-US"
	}
	resp := cscInfoResponse{
		Specs:                     cscSpecVersion,
		Name:                      "aruba-sign",
		Region:                    "IT",
		Lang:                      lang,
		Description:               "Local CSC API v2 bridge backed by Aruba ARSS remote signing",
		AuthType:                  []string{"oauth2client", "external"},
		OAuth2:                    s.cfg.BaseURL,
		AsynchronousOperationMode: false,
		Methods: []string{
			"info",
			"credentials/list",
			"credentials/info",
			"credentials/authorize",
			"signatures/signHash",
		},
		SignAlgorithms: cscSignAlgorithms{
			Algos: []string{
				oidSHA256WithRSA,
				oidRSAEncryption,
				oidECDSAWithSHA256,
			},
		},
	}
	writeCSCJSON(w, http.StatusOK, resp)
}

func (s *CSCServer) handleCredentialsList(w http.ResponseWriter, r *http.Request) {
	var req cscCredentialsListRequest
	if err := decodeCSCJSON(w, r, true, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	certsMode := req.Certificates
	if certsMode == "" {
		certsMode = "none"
	}
	if certsMode != "none" && certsMode != "single" && certsMode != "chain" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "valore non valido per certificates: usare none, single o chain")
		return
	}
	if req.MaxResults < 0 {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "maxResults non può essere negativo")
		return
	}
	names, profiles, err := s.ExposedProfiles()
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}

	var filteredIDs []string
	var filteredInfos []cscCredentialInfoResponse
	for _, name := range names {
		if !req.CredentialInfo && !req.OnlyValid {
			filteredIDs = append(filteredIDs, name)
			continue
		}
		cached, err := s.getCertificate(r.Context(), name, profiles[name])
		if err != nil {
			s.writeUpstreamError(w, err)
			return
		}
		info := s.buildCredentialInfo(name, cached, certsMode, req.CertInfo, req.AuthInfo, req.Lang)
		if req.OnlyValid && info.Cert.Status != "valid" {
			continue
		}
		filteredIDs = append(filteredIDs, name)
		if req.CredentialInfo {
			info.CredentialID = name
			filteredInfos = append(filteredInfos, info)
		}
	}

	start := 0
	if req.PageToken != "" {
		n, err := strconv.Atoi(req.PageToken)
		if err != nil || n < 0 || n > len(filteredIDs) {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "pageToken non valido")
			return
		}
		start = n
	}
	end := len(filteredIDs)
	nextToken := ""
	if req.MaxResults > 0 && start+req.MaxResults < end {
		end = start + req.MaxResults
		nextToken = strconv.Itoa(end)
	}

	resp := cscCredentialsListResponse{
		CredentialIDs: filteredIDs[start:end],
		NextPageToken: nextToken,
		OnlyValid:     req.OnlyValid,
	}
	if resp.CredentialIDs == nil {
		resp.CredentialIDs = []string{}
	}
	if req.CredentialInfo {
		resp.CredentialInfos = filteredInfos[start:end]
		if resp.CredentialInfos == nil {
			resp.CredentialInfos = []cscCredentialInfoResponse{}
		}
	}
	writeCSCJSON(w, http.StatusOK, resp)
}

func (s *CSCServer) handleCredentialsInfo(w http.ResponseWriter, r *http.Request) {
	var req cscCredentialsInfoRequest
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.CredentialID == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro credentialID obbligatorio")
		return
	}
	certsMode := req.Certificates
	if certsMode == "" {
		certsMode = "single"
	}
	if certsMode != "none" && certsMode != "single" && certsMode != "chain" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "valore non valido per certificates: usare none, single o chain")
		return
	}
	profile, ok, err := s.lookupProfile(req.CredentialID)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}
	if !ok {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "credentialID sconosciuto o non esposto")
		return
	}
	cached, err := s.getCertificate(r.Context(), req.CredentialID, profile)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	resp := s.buildCredentialInfo(req.CredentialID, cached, certsMode, req.CertInfo, req.AuthInfo, req.Lang)
	writeCSCJSON(w, http.StatusOK, resp)
}

func (s *CSCServer) handleCredentialsAuthorize(w http.ResponseWriter, r *http.Request) {
	var req cscAuthorizeRequest
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.CredentialID == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro credentialID obbligatorio")
		return
	}
	profile, ok, err := s.lookupProfile(req.CredentialID)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}
	if !ok {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "credentialID sconosciuto o non esposto")
		return
	}
	hashes, err := normalizeCSCHashes(req.Hashes, req.Hash)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.NumSignatures < 1 || req.NumSignatures != len(hashes) {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "numSignatures deve corrispondere esattamente al numero di hash (SCAL2)")
		return
	}
	hashAlgoOID, err := normalizeCSCHashAlgo(req.HashAlgorithmOID, req.HashAlgo)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	otp, err := extractCSCOTP(req.AuthData, req.OTP)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	switch s.cfg.OTPMode {
	case "explicit":
		if otp == "" {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "OTP obbligatorio in modalità explicit")
			return
		}
	case "auto":
		if otp != "" {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", "OTP esplicito non ammesso in modalità auto")
			return
		}
	}
	if otp == "" {
		if err := s.ensureAutoOTPAvailable(r.Context(), profile); err != nil {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}

	// Ensure the certificate is valid now (reads from cache without OTP).
	cached, err := s.getCertificate(r.Context(), req.CredentialID, profile)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	now := s.now()
	if cached.Cert == nil || now.Before(cached.Cert.NotBefore) || !now.Before(cached.Cert.NotAfter) {
		writeCSCError(w, http.StatusForbidden, "access_denied", "certificato non utilizzabile alla data corrente")
		return
	}

	ttl := s.cfg.SADTTL
	if req.ValidityPeriod > 0 {
		requested := time.Duration(req.ValidityPeriod) * time.Second
		if requested < ttl {
			if requested < time.Second {
				writeCSCError(w, http.StatusBadRequest, "invalid_request", "validityPeriod non valido")
				return
			}
			ttl = requested
		}
	}
	sad, expiresIn, err := s.sads.issue(req.CredentialID, hashes, hashAlgoOID, otp, ttl)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", "impossibile emettere SAD")
		return
	}
	writeCSCJSON(w, http.StatusOK, cscAuthorizeResponse{
		SAD:       sad,
		ExpiresIn: expiresIn,
	})
}

func (s *CSCServer) handleSignHash(w http.ResponseWriter, r *http.Request) {
	var req cscSignHashRequest
	if err := decodeCSCJSON(w, r, false, &req); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.CredentialID == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro credentialID obbligatorio")
		return
	}
	if req.SAD == "" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "parametro SAD obbligatorio")
		return
	}
	if req.OperationMode != "" && req.OperationMode != "S" {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "modalità asincrona non supportata: usare operationMode=S")
		return
	}
	profile, ok, err := s.lookupProfile(req.CredentialID)
	if err != nil {
		writeCSCError(w, http.StatusInternalServerError, "server_error", safeError(err))
		return
	}
	if !ok {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", "credentialID sconosciuto o non esposto")
		return
	}
	hashes, err := normalizeCSCHashes(req.Hashes, req.Hash)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	hashAlgoOID, err := normalizeCSCHashAlgo(req.HashAlgorithmOID, req.HashAlgo)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Load cached certificate first to validate signAlgo against the real key type
	// before consuming the single-use SAD.
	cached, err := s.getCertificate(r.Context(), req.CredentialID, profile)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	now := s.now()
	if cached.Cert == nil || now.Before(cached.Cert.NotBefore) || !now.Before(cached.Cert.NotAfter) {
		writeCSCError(w, http.StatusForbidden, "access_denied", "certificato non utilizzabile alla data corrente")
		return
	}
	if err := validateCSCSignAlgo(cached.Cert.PublicKey, req.SignAlgo, req.SignAlgoParams); err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Atomically verify SCAL2 binding and mark the SAD consumed BEFORE contacting Aruba.
	explicitOTP, err := s.sads.consume(req.SAD, req.CredentialID, hashes, hashAlgoOID)
	if err != nil {
		writeCSCError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	sigs, err := s.signHashesRemote(r.Context(), req.CredentialID, profile, cached, hashes, explicitOTP)
	if err != nil {
		s.writeUpstreamError(w, err)
		return
	}
	encoded := make([]string, len(sigs))
	for i, sig := range sigs {
		encoded[i] = base64.StdEncoding.EncodeToString(sig)
	}
	writeCSCJSON(w, http.StatusOK, cscSignHashResponse{Signatures: encoded})
}

func (s *CSCServer) signHashesRemote(ctx context.Context, profileName string, profile Profile, cached CachedCertificate, hashes [][]byte, explicitOTP string) ([][]byte, error) {
	// Serialize concurrent signing requests for the same profile in-process, then
	// acquire the cross-process profile lock so CLI invocations cannot collide.
	pmu := s.profileMutex(profileName)
	pmu.Lock()
	defer pmu.Unlock()

	account := profile.Account + "|" + profile.Item + "|" + profile.Key
	unlock, err := profileLock(s.cli.ConfigPath, account)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer s.cli.onForcedExit(unlock)()

	otpUsedFile, err := otpUsedPath(s.cli.ConfigPath, account)
	if err != nil {
		return nil, err
	}
	creds, err := profile.Load(ctx)
	if err != nil {
		return nil, err
	}

	otp := explicitOTP
	if otp == "" {
		lastUsed := lastOTPUse(otpUsedFile)
		s.signMu.Lock()
		prev := s.lastOTPs[account]
		s.signMu.Unlock()

		notify := func(wait time.Duration) {
			if s.cfg.LogErr != nil {
				s.cfg.LogErr(fmt.Sprintf("OTP di questa finestra già usato per %s: attendo il prossimo codice (%s)", profileName, wait))
			}
		}
		otp, err = profile.Code(ctx, creds, prev, lastUsed, notify)
		if err != nil {
			return nil, err
		}
		if err := recordOTPUse(otpUsedFile, time.Now()); err != nil {
			return nil, err
		}
		s.signMu.Lock()
		s.lastOTPs[account] = otp
		s.signMu.Unlock()
	} else {
		if err := recordOTPUse(otpUsedFile, time.Now()); err != nil {
			return nil, err
		}
	}

	client, err := s.cli.soap(profile.Endpoint)
	if err != nil {
		return nil, err
	}
	session, err := client.Session(ctx, creds, otp)
	if err != nil {
		return nil, err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		client.Close(closeCtx, creds, session)
	}()

	if w := clockSkewWarning(client); w != "" && s.cfg.LogErr != nil {
		s.cfg.LogErr(w)
	}

	// Never retry SignHash automatically after sending (SEC-07).
	out := make([][]byte, len(hashes))
	for i, digest := range hashes {
		sig, err := client.SignHash(ctx, digest, creds, cached.CertID, otp, session)
		if err != nil {
			return nil, err
		}
		if err := verifyRawSignature(cached.Cert.PublicKey, digest, sig); err != nil {
			return nil, fail(4, "response", "firma remota non corrisponde al certificato o all'impronta richiesta")
		}
		out[i] = sig
	}
	return out, nil
}

func (s *CSCServer) lookupProfile(name string) (Profile, bool, error) {
	_, profiles, err := s.ExposedProfiles()
	if err != nil {
		return Profile{}, false, err
	}
	p, ok := profiles[name]
	return p, ok, nil
}

func (s *CSCServer) getCertificate(ctx context.Context, name string, profile Profile) (CachedCertificate, error) {
	cacheKey := name + "|" + profile.Endpoint + "|" + profile.Certificate
	return s.certCache.Get(ctx, cacheKey, func(ctx context.Context) (Certificate, []*x509.Certificate, error) {
		creds, err := profile.Load(ctx)
		if err != nil {
			return Certificate{}, nil, err
		}
		client, err := s.cli.soap(profile.Endpoint)
		if err != nil {
			return Certificate{}, nil, err
		}
		cert, err := client.Certificate(ctx, creds, profile.Certificate)
		if err != nil {
			return Certificate{}, nil, err
		}
		if w := clockSkewWarning(client); w != "" && s.cfg.LogErr != nil {
			s.cfg.LogErr(w)
		}
		pool := []*x509.Certificate{cert.Cert}
		chain := issuerChain(ctx, cert.Cert, &pool, s.cli.fetcher())
		return cert, chain, nil
	})
}

func (s *CSCServer) ensureAutoOTPAvailable(ctx context.Context, profile Profile) error {
	if profile.Store == "1password" || profile.OTPKey != "" {
		return nil
	}
	if profile.Store == "keychain" {
		creds, err := profile.Load(ctx)
		if err != nil {
			return err
		}
		if creds.OTPURI != "" {
			return nil
		}
	}
	return errors.New("nessun generatore auto-OTP configurato per il profilo: passare il campo OTP nella richiesta")
}

func (s *CSCServer) buildCredentialInfo(name string, cached CachedCertificate, certsMode string, certInfo, authInfo bool, reqLang string) cscCredentialInfoResponse {
	now := s.now()
	valid := cached.Cert != nil && !now.Before(cached.Cert.NotBefore) && now.Before(cached.Cert.NotAfter)
	certStatus := "expired"
	if valid {
		certStatus = "valid"
	}

	ci := cscCertInfo{Status: certStatus}
	switch certsMode {
	case "single":
		if cached.Cert != nil {
			ci.Certificates = []string{base64.StdEncoding.EncodeToString(cached.Cert.Raw)}
		}
	case "chain":
		for _, c := range cached.Chain {
			ci.Certificates = append(ci.Certificates, base64.StdEncoding.EncodeToString(c.Raw))
		}
	}
	if certInfo && cached.Cert != nil {
		ci.SubjectDN = cached.Cert.Subject.String()
		ci.IssuerDN = cached.Cert.Issuer.String()
		ci.SerialNumber = formatCSCSerial(cached.Cert.SerialNumber)
		ci.ValidFrom = formatCSCTime(cached.Cert.NotBefore)
		ci.ValidTo = formatCSCTime(cached.Cert.NotAfter)
	}

	auth := cscAuthInfo{Mode: "explicit"}
	if s.cfg.OTPMode == "auto" {
		auth.Mode = "implicit"
	} else {
		auth.Expression = "OTP"
		if authInfo || s.cfg.OTPMode == "explicit" {
			desc := "Codice OTP Aruba"
			if s.cfg.OTPMode == "any" {
				desc = "Codice OTP Aruba (opzionale se configurato auto-OTP sul profilo)"
			}
			auth.Objects = []cscAuthObject{{
				Type:        "Password",
				ID:          "OTP",
				Label:       "OTP",
				Description: desc,
				Format:      "N",
				Generator:   "totp",
			}}
		}
	}

	lang := "it-IT"
	if strings.HasPrefix(strings.ToLower(reqLang), "en") {
		lang = "en-US"
	}

	var keyMeta cscKeyInfo
	if cached.Cert != nil {
		keyMeta = cscKeyMetadata(cached.Cert.PublicKey, valid)
	} else {
		keyMeta = cscKeyInfo{Status: "disabled"}
	}

	return cscCredentialInfoResponse{
		Description: "Profilo aruba-sign: " + name,
		Key:         keyMeta,
		Cert:        ci,
		Auth:        auth,
		SCAL:        "2",
		Multisign:   cscMaxHashes,
		Lang:        lang,
	}
}

func (s *CSCServer) writeUpstreamError(w http.ResponseWriter, err error) {
	msg := safeError(err)
	kind := errorKind(err)
	switch ExitCode(err) {
	case 2:
		writeCSCError(w, http.StatusBadRequest, "invalid_request", msg)
	case 3:
		if kind == "locked" {
			writeCSCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", msg)
			return
		}
		writeCSCError(w, http.StatusForbidden, "access_denied", msg)
	case 4:
		if kind == "aruba_rejected" {
			writeCSCError(w, http.StatusBadRequest, "invalid_request", msg)
			return
		}
		writeCSCError(w, http.StatusServiceUnavailable, "temporarily_unavailable", msg)
	default:
		writeCSCError(w, http.StatusInternalServerError, "server_error", msg)
	}
}
