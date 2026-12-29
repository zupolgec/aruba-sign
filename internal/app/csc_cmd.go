package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func (c *CLI) cscCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "csc",
		Short: "Bridge locale CSC API v2 (ETSI TS 119 432) su loopback",
		Long:  "Espone un server locale conforme a Cloud Signature Consortium (CSC) API v2.0\nsu interfaccia di loopback (127.0.0.1), collegato alla firma remota di impronte\nAruba ARSS (SignHash) con cache certificati e gestione OTP.",
		Args:  unknownSubcommand,
		RunE:  func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}

	var (
		listenAddr               string
		allowNonLoopback         bool
		publicURL                string
		stateDir                 string
		tokenFD                  int
		tokenEnv                 string
		oauthClientID            string
		useTLS                   bool
		tlsCertPath              string
		tlsKeyPath               string
		tlsCertOut               string
		otpMode                  string
		sadTTL                   time.Duration
		certCacheTTL             time.Duration
		prefetch                 bool
		envProfile               string
		envUsernameVar           string
		envPasswordVar           string
		envOTPUriVar             string
		envDomain                string
		envCertificate           string
		envEndpoint              string
		sidetoneMode             string
		sidetoneTokenFD          int
		sidetoneTokenEnv         string
		sidetoneURL              string
		sidetoneTitle            string
		sidetoneDevices          []string
		sidetoneWebhook          bool
		sidetoneCallbackSecretFD int
		sidetoneCallbackSecretEn string
		approvalTimeout          time.Duration
		vaultDir                 string
		vaultKeyEnv              string
		vaultKeyFD               int
		adminTokenEnv            string
		adminTokenFD             int
	)

	serve := &cobra.Command{
		Use:   "serve",
		Args:  cobra.NoArgs,
		Short: "Avvia il server CSC API v2 (loopback locale o opt-in container/reverse-proxy)",
		Long:  "Avvia un server HTTP/HTTPS conforme a CSC API v2.0.0.0 protetto da Bearer token /\nOAuth2 client_credentials. Di default ascolta solo su loopback con HTTPS effimero.\nSupporta opzionalmente approvazione push OOB via Sidetone (HTTP 202 + authorizeCheck)\ne modalità container/reverse-proxy opt-in (--allow-non-loopback + --public-url).\nNessun segreto viene scritto su disco o negli argomenti della riga di comando.",
		RunE: func(cmd *cobra.Command, args []string) error {
			// Optional non-secret container config fallbacks (for FROM scratch
			// images where no shell is available to override CMD flags).
			if !cmd.Flags().Changed("public-url") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_PUBLIC_URL")); v != "" {
					publicURL = v
				}
			}
			if !cmd.Flags().Changed("env-profile") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_ENV_PROFILE")); v != "" {
					envProfile = v
				}
			}
			if !cmd.Flags().Changed("domain") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_DOMAIN")); v != "" {
					envDomain = v
				}
			}
			if !cmd.Flags().Changed("certificate") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_CERTIFICATE")); v != "" {
					envCertificate = v
				}
			}
			if !cmd.Flags().Changed("endpoint") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_ENDPOINT")); v != "" {
					envEndpoint = v
				}
			}
			if !cmd.Flags().Changed("otp-mode") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_OTP_MODE")); v != "" {
					otpMode = v
				}
			}
			if !cmd.Flags().Changed("sidetone-mode") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_SIDETONE_MODE")); v != "" {
					sidetoneMode = v
					if !cmd.Flags().Changed("sidetone-token-env") && !cmd.Flags().Changed("sidetone-token-fd") && sidetoneMode != "off" {
						if name := strings.TrimSpace(os.Getenv("ARUBA_CSC_SIDETONE_TOKEN_ENV")); name != "" {
							sidetoneTokenEnv = name
						} else if strings.TrimSpace(os.Getenv("SIDETONE_TOKEN")) != "" {
							sidetoneTokenEnv = "SIDETONE_TOKEN"
						}
					}
				}
			}
			if !cmd.Flags().Changed("sidetone-webhook") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_SIDETONE_WEBHOOK")); strings.EqualFold(v, "true") || v == "1" {
					sidetoneWebhook = true
				}
			}
			if !cmd.Flags().Changed("sidetone-title") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_SIDETONE_TITLE")); v != "" {
					sidetoneTitle = v
				}
			}
			if !cmd.Flags().Changed("sidetone-device") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_SIDETONE_DEVICE")); v != "" {
					for _, part := range strings.Split(v, ",") {
						if p := strings.TrimSpace(part); p != "" {
							sidetoneDevices = append(sidetoneDevices, p)
						}
					}
				}
			}
			if !cmd.Flags().Changed("vault-dir") {
				if v := strings.TrimSpace(os.Getenv("ARUBA_CSC_VAULT_DIR")); v != "" {
					vaultDir = v
				}
			}
			if vaultDir != "" {
				if !cmd.Flags().Changed("vault-key-env") && !cmd.Flags().Changed("vault-key-fd") && strings.TrimSpace(os.Getenv("ARUBA_CSC_VAULT_KEY")) != "" {
					vaultKeyEnv = "ARUBA_CSC_VAULT_KEY"
				}
				if !cmd.Flags().Changed("admin-token-env") && !cmd.Flags().Changed("admin-token-fd") && strings.TrimSpace(os.Getenv("ARUBA_CSC_ADMIN_TOKEN")) != "" {
					adminTokenEnv = "ARUBA_CSC_ADMIN_TOKEN"
				}
			}

			if otpMode != "any" && otpMode != "auto" && otpMode != "explicit" {
				return fail(2, "otp_mode", "valore non valido per --otp-mode: usare any, auto oppure explicit")
			}
			if sidetoneMode != "off" && sidetoneMode != "approval" && sidetoneMode != "reply" {
				return fail(2, "sidetone_mode", "valore non valido per --sidetone-mode: usare off, approval oppure reply")
			}
			if sadTTL < cscMinSADTTL || sadTTL > cscMaxSADTTL {
				return fail(2, "sad_ttl", "valore non valido per --sad-ttl: consentito tra 10s e 5m")
			}
			if certCacheTTL < 0 {
				return fail(2, "cert_cache_ttl", "valore non valido per --cert-cache-ttl: usare una durata >= 0")
			}
			explicitListen := cmd.Flags().Changed("listen")
			if allowNonLoopback && !explicitListen {
				return fail(2, "listen", "--allow-non-loopback richiede --listen esplicito (es. --listen 0.0.0.0:8080)")
			}
			var boundListen string
			if explicitListen {
				var err error
				boundListen, err = validateListenAddr(listenAddr, allowNonLoopback)
				if err != nil {
					return err
				}
			}
			var normalizedPublicURL string
			if publicURL != "" {
				var err error
				normalizedPublicURL, err = validatePublicURL(publicURL)
				if err != nil {
					return err
				}
			}
			useTokenFD := cmd.Flags().Changed("token-fd")
			if useTokenFD && tokenEnv != "" {
				return fail(2, "token", "scegliere --token-fd oppure --token-env, non entrambi")
			}
			if useTokenFD && tokenFD < 3 {
				return fail(2, "token_fd", "valore non valido per --token-fd: usare un descriptor privato >= 3")
			}
			if tokenEnv != "" && !validEnvVarName(tokenEnv) {
				return fail(2, "token_env", "valore non valido per --token-env: indicare il nome della variabile d'ambiente, non il token")
			}
			if (tlsCertPath != "") != (tlsKeyPath != "") {
				return fail(2, "tls", "specificare sia --tls-cert sia --tls-key")
			}
			if tlsCertOut != "" && (!useTLS || tlsCertPath != "") {
				return fail(2, "tls", "--tls-cert-out si usa solo con --tls effimero (senza --tls-cert)")
			}
			if allowNonLoopback {
				if !useTokenFD && tokenEnv == "" && vaultDir == "" {
					return fail(2, "token", "--allow-non-loopback richiede autenticazione esplicita via --token-env, --token-fd oppure --vault-dir")
				}
				if useTLS && tlsCertPath == "" {
					return fail(2, "tls", "--allow-non-loopback con --tls richiede --tls-cert e --tls-key (oppure usare --tls=false dietro reverse proxy HTTPS con --public-url)")
				}
				if !useTLS && normalizedPublicURL == "" {
					return fail(2, "public_url", "--allow-non-loopback con --tls=false (reverse proxy TLS) richiede --public-url https://...")
				}
			}

			// Optional persistent multi-user encrypted vault (--vault-dir).
			var (
				vaultStore *VaultStore
				adminToken string
			)
			useVaultKeyFD := cmd.Flags().Changed("vault-key-fd")
			useAdminTokFD := cmd.Flags().Changed("admin-token-fd")
			if vaultDir != "" {
				if useVaultKeyFD && vaultKeyEnv != "" {
					return fail(2, "vault_key", "scegliere --vault-key-fd oppure --vault-key-env, non entrambi")
				}
				var vaultKey string
				switch {
				case useVaultKeyFD:
					if vaultKeyFD < 3 {
						return fail(2, "vault_key_fd", "valore non valido per --vault-key-fd: usare un descriptor privato >= 3")
					}
					b, err := readFD(vaultKeyFD)
					if err != nil {
						return err
					}
					vaultKey = strings.TrimSpace(string(b))
				case vaultKeyEnv != "":
					if !validEnvVarName(vaultKeyEnv) {
						return fail(2, "vault_key_env", "valore non valido per --vault-key-env: indicare il nome della variabile d'ambiente")
					}
					vaultKey = strings.TrimSpace(os.Getenv(vaultKeyEnv))
				default:
					return fail(2, "vault_key", "--vault-dir richiede --vault-key-env (es. ARUBA_CSC_VAULT_KEY) oppure --vault-key-fd")
				}
				var err error
				vaultStore, err = NewVaultStore(vaultDir, vaultKey, nil)
				if err != nil {
					return err
				}
				if useAdminTokFD && adminTokenEnv != "" {
					return fail(2, "admin_token", "scegliere --admin-token-fd oppure --admin-token-env, non entrambi")
				}
				switch {
				case useAdminTokFD:
					if adminTokenFD < 3 {
						return fail(2, "admin_token_fd", "valore non valido per --admin-token-fd: usare un descriptor privato >= 3")
					}
					b, err := readFD(adminTokenFD)
					if err != nil {
						return err
					}
					adminToken = strings.TrimSpace(string(b))
				case adminTokenEnv != "":
					if !validEnvVarName(adminTokenEnv) {
						return fail(2, "admin_token_env", "valore non valido per --admin-token-env: indicare il nome della variabile d'ambiente")
					}
					adminToken = strings.TrimSpace(os.Getenv(adminTokenEnv))
				}
				if adminToken != "" && len(adminToken) < 16 {
					return fail(2, "admin_token", "il token amministratore deve avere almeno 16 caratteri")
				}
			}

			var token string
			autoToken := false
			switch {
			case useTokenFD:
				b, err := readFD(tokenFD)
				if err != nil {
					return err
				}
				token = strings.TrimSpace(string(b))
				if len(token) < 16 {
					return fail(2, "token", "il token da --token-fd deve avere almeno 16 caratteri")
				}
			case tokenEnv != "":
				token = strings.TrimSpace(os.Getenv(tokenEnv))
				if token == "" && vaultStore != nil {
					// In multi-user vault mode, per-user scoped tokens authenticate CSC calls;
					// a global ARUBA_CSC_TOKEN is optional.
				} else if len(token) < 16 {
					return fail(2, "token", "variabile "+tokenEnv+" mancante o token troppo corto (minimo 16 caratteri)")
				}
			case vaultStore != nil:
				// Per-user vault tokens only (no global static Bearer token).
			default:
				var err error
				token, err = randomSecretToken()
				if err != nil {
					return err
				}
				autoToken = true
			}

			// Optional headless inline env profile (no profiles.json needed in Docker/Coolify).
			var inlineProfiles map[string]Profile
			if envProfile != "" {
				if strings.ContainsAny(envProfile, "/\\\r\n ") {
					return fail(2, "env_profile", "nome profilo non valido per --env-profile")
				}
				if !validEnvVarName(envUsernameVar) || !validEnvVarName(envPasswordVar) || (envOTPUriVar != "" && !validEnvVarName(envOTPUriVar)) {
					return fail(2, "env_profile", "specificare nomi validi di variabili d'ambiente per --username-env, --password-env e --otp-uri-env")
				}
				if _, err := NewSOAP(envEndpoint); err != nil {
					return err
				}
				inlineProfiles = map[string]Profile{
					envProfile: {
						Store:            "env",
						UsernameEnv:      envUsernameVar,
						PasswordEnv:      envPasswordVar,
						OTPUriEnv:        envOTPUriVar,
						Domain:           envDomain,
						Certificate:      envCertificate,
						Endpoint:         envEndpoint,
						DocumentTransfer: "hash_only",
					},
				}
			}

			// Optional Sidetone OOB approval backend.
			var (
				approver              OOBApprover
				webhookCallbackSecret string
			)
			useSidetoneTokenFD := cmd.Flags().Changed("sidetone-token-fd")
			useSidetoneSecretFD := cmd.Flags().Changed("sidetone-callback-secret-fd")
			if sidetoneMode == "off" {
				if useSidetoneTokenFD || sidetoneTokenEnv != "" || sidetoneWebhook {
					return fail(2, "sidetone_mode", "specificare --sidetone-mode approval|reply per attivare Sidetone")
				}
			} else {
				if useSidetoneTokenFD && sidetoneTokenEnv != "" {
					return fail(2, "sidetone_token", "scegliere --sidetone-token-fd oppure --sidetone-token-env, non entrambi")
				}
				if !useSidetoneTokenFD && sidetoneTokenEnv == "" {
					return fail(2, "sidetone_token", "--sidetone-mode richiede --sidetone-token-env oppure --sidetone-token-fd")
				}
				if useSidetoneTokenFD && sidetoneTokenFD < 3 {
					return fail(2, "sidetone_token_fd", "valore non valido per --sidetone-token-fd: usare un descriptor privato >= 3")
				}
				if sidetoneTokenEnv != "" && !validEnvVarName(sidetoneTokenEnv) {
					return fail(2, "sidetone_token_env", "valore non valido per --sidetone-token-env: indicare il nome della variabile d'ambiente, non il token")
				}
				var stToken string
				if useSidetoneTokenFD {
					b, err := readFD(sidetoneTokenFD)
					if err != nil {
						return err
					}
					stToken = strings.TrimSpace(string(b))
				} else {
					stToken = strings.TrimSpace(os.Getenv(sidetoneTokenEnv))
				}
				if stToken == "" {
					return fail(2, "sidetone_token", "token Sidetone mancante")
				}
				stClient, err := NewSidetoneClient(SidetoneConfig{
					BaseURL:   sidetoneURL,
					Token:     stToken,
					Mode:      OOBApprovalMode(sidetoneMode),
					Title:     sidetoneTitle,
					DeviceIDs: sidetoneDevices,
				})
				if err != nil {
					return err
				}
				approver = stClient

				if sidetoneWebhook {
					if normalizedPublicURL == "" {
						return fail(2, "public_url", "--sidetone-webhook richiede --public-url https://...")
					}
					if useSidetoneSecretFD && sidetoneCallbackSecretEn != "" {
						return fail(2, "sidetone_callback_secret", "scegliere --sidetone-callback-secret-fd oppure --sidetone-callback-secret-env, non entrambi")
					}
					switch {
					case useSidetoneSecretFD:
						if sidetoneCallbackSecretFD < 3 {
							return fail(2, "sidetone_callback_secret_fd", "valore non valido per --sidetone-callback-secret-fd: usare un descriptor privato >= 3")
						}
						b, err := readFD(sidetoneCallbackSecretFD)
						if err != nil {
							return err
						}
						webhookCallbackSecret = strings.TrimSpace(string(b))
					case sidetoneCallbackSecretEn != "":
						if !validEnvVarName(sidetoneCallbackSecretEn) {
							return fail(2, "sidetone_callback_secret_env", "valore non valido per --sidetone-callback-secret-env: indicare il nome della variabile d'ambiente")
						}
						webhookCallbackSecret = strings.TrimSpace(os.Getenv(sidetoneCallbackSecretEn))
					default:
						webhookCallbackSecret, err = randomSecretToken()
						if err != nil {
							return err
						}
					}
				} else if useSidetoneSecretFD || sidetoneCallbackSecretEn != "" {
					return fail(2, "sidetone_webhook", "--sidetone-callback-secret-* richiede --sidetone-webhook")
				}
			}

			var logErr func(string)
			if !c.JSON {
				logErr = func(msg string) {
					fmt.Fprintln(c.Err, paint(c.printErrColor, ansiYellow, "attenzione:")+" "+msg)
				}
			}

			cscSrv, err := NewCSCServer(c, CSCServerConfig{
				BaseURL:               normalizedPublicURL,
				Token:                 token,
				OAuthClientID:         oauthClientID,
				OnlyProfile:           c.Profile,
				InlineProfiles:        inlineProfiles,
				Vault:                 vaultStore,
				AdminToken:            adminToken,
				StateDir:              stateDir,
				OTPMode:               otpMode,
				SADTTL:                sadTTL,
				CertCacheTTL:          certCacheTTL,
				Approver:              approver,
				SidetoneBaseURL:       sidetoneURL,
				SidetoneTitle:         sidetoneTitle,
				ApprovalTimeout:       approvalTimeout,
				WebhookCallbackSecret: webhookCallbackSecret,
				LogErr:                logErr,
			})
			if err != nil {
				return err
			}

			profiles, _, err := cscSrv.ExposedProfiles()
			if err != nil {
				return err
			}
			if len(profiles) == 0 && vaultStore == nil {
				return &Error{
					Code:    2,
					Kind:    "profile",
					Message: "nessun profilo di firma configurato da esporre via CSC",
					Hint:    "creare un profilo con aruba-sign profile add NOME --store 1password|keychain|env oppure usare --env-profile NOME o --vault-dir DIR",
				}
			}

			if prefetch {
				if err := cscSrv.Prefetch(cmd.Context()); err != nil {
					return err
				}
			}

			var (
				tlsCfg        *tls.Config
				tlsCertOutput string
				ephemeralCA   bool
				tempCertPath  string
			)
			if tlsCertPath != "" {
				cert, err := tls.LoadX509KeyPair(tlsCertPath, tlsKeyPath)
				if err != nil {
					return fail(2, "tls", "certificato o chiave TLS non leggibili")
				}
				tlsCfg = &tls.Config{
					MinVersion:   tls.VersionTLS12,
					Certificates: []tls.Certificate{cert},
				}
				tlsCertOutput = tlsCertPath
			} else if useTLS {
				cert, certPEM, err := generateEphemeralLoopbackTLS()
				if err != nil {
					return fail(1, "tls", "impossibile generare certificato TLS effimero")
				}
				tlsCfg = &tls.Config{
					MinVersion:   tls.VersionTLS12,
					Certificates: []tls.Certificate{cert},
				}
				ephemeralCA = true
				if tlsCertOut != "" {
					if err := writePublicPEM(tlsCertOut, certPEM); err != nil {
						return err
					}
					tlsCertOutput = tlsCertOut
				} else {
					f, err := os.CreateTemp("", "aruba-sign-csc-ca-*.pem")
					if err != nil {
						return fail(2, "tls", "impossibile scrivere il certificato CA pubblico temporaneo")
					}
					tempCertPath = f.Name()
					_, writeErr := f.Write(certPEM)
					closeErr := f.Close()
					if writeErr != nil || closeErr != nil {
						os.Remove(tempCertPath)
						return fail(2, "tls", "impossibile salvare il certificato CA pubblico temporaneo")
					}
					tlsCertOutput = tempCertPath
					cleanupCert := func() { os.Remove(tempCertPath) }
					defer cleanupCert()
					defer c.onForcedExit(cleanupCert)()
				}
			}

			ln, err := listenLoopbackAuto(boundListen, explicitListen)
			if err != nil {
				return err
			}
			defer ln.Close()

			scheme := "http"
			serveLn := ln
			if tlsCfg != nil {
				scheme = "https"
				serveLn = tls.NewListener(ln, tlsCfg)
			}
			listenURL := scheme + "://" + ln.Addr().String()
			advertisedURL := listenURL
			if normalizedPublicURL != "" {
				advertisedURL = normalizedPublicURL
			}
			cscSrv.SetBaseURL(advertisedURL)

			sweeperCtx, cancelSweeper := context.WithCancel(cmd.Context())
			defer cancelSweeper()
			cscSrv.StartSweeper(sweeperCtx)

			httpSrv := &http.Server{
				Handler:           cscSrv,
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      120 * time.Second,
				IdleTimeout:       60 * time.Second,
			}

			if err := c.printCSCStartup(listenURL, advertisedURL, oauthClientID, token, autoToken, tlsCfg != nil, ephemeralCA, tlsCertOutput, otpMode, sidetoneMode, sidetoneWebhook, sadTTL, certCacheTTL, approvalTimeout, profiles); err != nil {
				return err
			}

			serveErr := make(chan error, 1)
			go func() {
				err := httpSrv.Serve(serveLn)
				if errors.Is(err, http.ErrServerClosed) {
					err = nil
				}
				serveErr <- err
			}()

			select {
			case err := <-serveErr:
				cancelSweeper()
				cscSrv.CancelAllPending()
				return err
			case <-cmd.Context().Done():
				cancelSweeper()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shutdownCtx)
				<-serveErr
				cscSrv.CancelAllPending()
				return nil
			}
		},
	}

	f := serve.Flags()
	f.StringVar(&listenAddr, "listen", "", "indirizzo di ascolto (default: loopback 127.0.0.1:8080, poi 8443, poi porta libera)")
	f.BoolVar(&allowNonLoopback, "allow-non-loopback", false, "consente bind non-loopback (es. 0.0.0.0:8080 in container; richiede --token-env/--token-fd)")
	f.StringVar(&publicURL, "public-url", "", "URL pubblico HTTPS (es. https://sign.example.com) dietro reverse proxy TLS")
	f.StringVar(&stateDir, "state-dir", "", "directory scrivibile per lock e stato finestra OTP (default: accanto alla config o /tmp)")
	f.IntVar(&tokenFD, "token-fd", -1, "descriptor privato >=3 contenente il Bearer token / client_secret")
	f.StringVar(&tokenEnv, "token-env", "", "variabile d'ambiente da cui leggere il Bearer token (opt-in)")
	f.StringVar(&oauthClientID, "oauth2-client-id", cscDefaultOAuthClientID, "client_id per POST /oauth2/token (client_credentials)")
	f.BoolVar(&useTLS, "tls", true, "abilita HTTPS con CA+leaf ECDSA effimeri su loopback (usare --tls=false dietro reverse proxy)")
	f.StringVar(&tlsCertPath, "tls-cert", "", "percorso certificato TLS PEM (richiede --tls-key)")
	f.StringVar(&tlsKeyPath, "tls-key", "", "percorso chiave privata TLS PEM (richiede --tls-cert)")
	f.StringVar(&tlsCertOut, "tls-cert-out", "", "scrive il certificato CA pubblico effimero in questo percorso PEM")
	f.Var(choice(&otpMode, "any", "any|auto|explicit"), "otp-mode", "gestione OTP nelle autorizzazioni CSC")
	f.DurationVar(&sadTTL, "sad-ttl", cscDefaultSADTTL, "durata di validità dei token SAD (10s..5m)")
	f.DurationVar(&certCacheTTL, "cert-cache-ttl", cscDefaultCertCacheTTL, "durata cache certificati X.509 (0 disattiva)")
	f.BoolVar(&prefetch, "prefetch", false, "precarica i certificati all'avvio senza consumare OTP")

	// Headless / Docker inline env profile options (zero profiles.json needed).
	f.StringVar(&envProfile, "env-profile", "", "espone un profilo in memoria da variabili d'ambiente senza profiles.json")
	f.StringVar(&envUsernameVar, "username-env", "ARUBA_USERNAME", "variabile d'ambiente username per --env-profile")
	f.StringVar(&envPasswordVar, "password-env", "ARUBA_PASSWORD", "variabile d'ambiente password per --env-profile")
	f.StringVar(&envOTPUriVar, "otp-uri-env", "ARUBA_OTP_URI", "variabile d'ambiente URI otpauth://totp opzionale per --env-profile")
	f.StringVar(&envDomain, "domain", "firma", "dominio firma Aruba per --env-profile")
	f.StringVar(&envCertificate, "certificate", "", "ID o SHA-256 certificato per --env-profile")
	f.StringVar(&envEndpoint, "endpoint", DefaultEndpoint, "endpoint SOAP Aruba per --env-profile")

	// Sidetone OOB push approval options.
	f.Var(choice(&sidetoneMode, "off", "off|approval|reply"), "sidetone-mode", "approvazione push OOB via Sidetone (approval=1-tap+auto-OTP, reply=OTP in risposta)")
	f.StringVar(&sidetoneTokenEnv, "sidetone-token-env", "", "variabile d'ambiente contenente il token Sidetone (whk_... o hark_...)")
	f.IntVar(&sidetoneTokenFD, "sidetone-token-fd", -1, "descriptor privato >=3 contenente il token Sidetone")
	f.StringVar(&sidetoneURL, "sidetone-url", sidetoneDefaultBaseURL, "URL base API Sidetone")
	f.StringVar(&sidetoneTitle, "sidetone-title", sidetoneDefaultTitle, "titolo delle notifiche Sidetone")
	f.StringArrayVar(&sidetoneDevices, "sidetone-device", nil, "ID dispositivo Sidetone opzionale (ripetibile)")
	f.BoolVar(&sidetoneWebhook, "sidetone-webhook", false, "abilita callback webhook Sidetone (richiede token whk_... e --public-url)")
	f.StringVar(&sidetoneCallbackSecretEn, "sidetone-callback-secret-env", "", "variabile d'ambiente opzionale per il Bearer secret callback Sidetone")
	f.IntVar(&sidetoneCallbackSecretFD, "sidetone-callback-secret-fd", -1, "descriptor privato >=3 opzionale per il Bearer secret callback Sidetone")
	f.DurationVar(&approvalTimeout, "approval-timeout", cscDefaultApprovalTimeout, "timeout massimo attesa approvazione OOB (30s..10m)")

	// Persistent multi-user encrypted vault & Passkey PRF enrollment/admin options.
	f.StringVar(&vaultDir, "vault-dir", "", "directory persistente per vault cifrato multi-utente (es. /data; env ARUBA_CSC_VAULT_DIR)")
	f.StringVar(&vaultKeyEnv, "vault-key-env", "", "variabile d'ambiente chiave master AES-256-GCM del vault (default ARUBA_CSC_VAULT_KEY)")
	f.IntVar(&vaultKeyFD, "vault-key-fd", -1, "descriptor privato >=3 contenente la chiave master del vault")
	f.StringVar(&adminTokenEnv, "admin-token-env", "", "variabile d'ambiente Bearer token per /admin (default ARUBA_CSC_ADMIN_TOKEN)")
	f.IntVar(&adminTokenFD, "admin-token-fd", -1, "descriptor privato >=3 contenente il token /admin")

	// Native healthcheck subcommand for FROM scratch containers (no curl/shell needed).
	var (
		hcURL     string
		hcTimeout time.Duration
	)
	healthcheck := &cobra.Command{
		Use:   "healthcheck",
		Args:  cobra.NoArgs,
		Short: "Verifica l'endpoint /healthz del server CSC (per Docker HEALTHCHECK)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if hcTimeout <= 0 || hcTimeout > 30*time.Second {
				return fail(2, "timeout", "valore non valido per --timeout: usare una durata tra 1ms e 30s")
			}
			hcClient := &http.Client{Timeout: hcTimeout}
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, hcURL, nil)
			if err != nil {
				return fail(2, "url", "URL healthcheck non valido")
			}
			resp, err := hcClient.Do(req)
			if err != nil {
				return fail(4, "network", "healthcheck fallito: endpoint non raggiungibile")
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fail(4, "healthcheck", fmt.Sprintf("healthcheck fallito: HTTP %d", resp.StatusCode))
			}
			return nil
		},
	}
	healthcheck.Flags().StringVar(&hcURL, "url", "http://127.0.0.1:8080/healthz", "URL endpoint /healthz da controllare")
	healthcheck.Flags().DurationVar(&hcTimeout, "timeout", 3*time.Second, "timeout richiesta healthcheck")

	root.AddCommand(serve, healthcheck)
	return root
}

// listenLoopbackAuto binds the requested loopback address when explicit is true,
// or tries 127.0.0.1:8080, 127.0.0.1:8443, and finally an ephemeral free port.
func listenLoopbackAuto(addr string, explicit bool) (net.Listener, error) {
	return listenLoopbackWithCandidates(addr, explicit, []string{"127.0.0.1:8080", "127.0.0.1:8443", "127.0.0.1:0"})
}

func listenLoopbackWithCandidates(addr string, explicit bool, candidates []string) (net.Listener, error) {
	if explicit {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, fail(2, "listen", "impossibile aprire "+addr+": "+err.Error())
		}
		return ln, nil
	}
	var lastErr error
	for _, cand := range candidates {
		ln, err := net.Listen("tcp", cand)
		if err == nil {
			return ln, nil
		}
		lastErr = err
	}
	return nil, fail(2, "listen", "impossibile aprire una porta locale su 127.0.0.1: "+lastErr.Error())
}

func (c *CLI) printCSCStartup(listenURL, baseURL, oauthClientID, token string, autoToken, tlsEnabled, ephemeralCA bool, tlsCertPath, otpMode, sidetoneMode string, sidetoneWebhook bool, sadTTL, certCacheTTL, approvalTimeout time.Duration, profiles []string) error {
	if c.JSON {
		out := map[string]any{
			"schema_version":         1,
			"url":                    baseURL,
			"listen_url":             listenURL,
			"csc_base_url":           baseURL + "/csc/v2",
			"oauth2_token_url":       baseURL + "/oauth2/token",
			"oauth2_client_id":       oauthClientID,
			"healthz_url":            listenURL + "/healthz",
			"auth_mode":              "bearer_or_oauth2_client_credentials",
			"tls":                    tlsEnabled,
			"otp_mode":               otpMode,
			"oob_approval":           sidetoneMode,
			"sad_ttl_seconds":        int(sadTTL.Seconds()),
			"cert_cache_ttl_seconds": int(certCacheTTL.Seconds()),
			"profiles":               profiles,
		}
		if sidetoneMode != "off" {
			out["approval_timeout_seconds"] = int(approvalTimeout.Seconds())
			out["sidetone_webhook"] = sidetoneWebhook
			if sidetoneWebhook {
				out["sidetone_callback_url"] = baseURL + cscOOBCallbackPath
			}
		}
		if autoToken {
			out["token"] = token
		}
		if tlsCertPath != "" {
			out["tls_cert"] = tlsCertPath
			if ephemeralCA {
				out["tls_ca_cert"] = tlsCertPath
			}
		}
		return c.emit(out)
	}
	rows := [][]string{
		{"server url", baseURL},
		{"endpoint csc v2", baseURL + "/csc/v2"},
		{"oauth2 token", baseURL + "/oauth2/token (client_id=" + oauthClientID + ")"},
		{"healthz", listenURL + "/healthz"},
		{"profili esposti", strings.Join(profiles, ", ")},
		{"modalità otp", otpMode},
		{"durata sad", sadTTL.String()},
	}
	if listenURL != baseURL {
		rows = append(rows, []string{"ascolto locale", listenURL})
	}
	if sidetoneMode != "off" {
		modeDesc := "sidetone (" + sidetoneMode + ", timeout " + approvalTimeout.String() + ")"
		if sidetoneWebhook {
			modeDesc += " + webhook callback"
		} else {
			modeDesc += " + polling"
		}
		rows = append(rows, []string{"approvazione oob", modeDesc})
	}
	if tlsEnabled {
		if ephemeralCA {
			rows = append(rows, []string{"certificato CA", tlsCertPath + " (da caricare nel client come \"CA certificate\", es. Darkline)"})
		} else {
			rows = append(rows, []string{"certificato tls", tlsCertPath + " (fornito con --tls-cert; nel client caricare la relativa CA)"})
		}
	}
	if autoToken {
		rows = append(rows, []string{"bearer / secret", token})
	} else {
		rows = append(rows, []string{"bearer / secret", "(fornito esternamente)"})
	}
	if err := c.printTable(nil, rows); err != nil {
		return err
	}
	hintTarget := "su loopback"
	if listenURL != baseURL || !strings.Contains(listenURL, "127.0.0.1") && !strings.Contains(listenURL, "[::1]") {
		hintTarget = "attivo"
	}
	fmt.Fprintln(c.Err, paint(c.printErrColor, ansiDim, "hint:")+" server CSC "+hintTarget+"; premere Ctrl-C per fermare")
	return nil
}

func writePublicPEM(path string, pemBytes []byte) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fail(2, "tls", "--tls-cert-out non può puntare a un collegamento simbolico")
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".aruba-sign-tls-*")
	if err != nil {
		return fail(2, "tls", "impossibile scrivere il certificato TLS in "+dir)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(pemBytes); err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return fail(2, "tls", "scrittura certificato TLS incompleta")
	}
	if err := os.Rename(tmp, path); err != nil {
		return fail(2, "tls", "impossibile salvare il certificato TLS in "+path)
	}
	return nil
}
