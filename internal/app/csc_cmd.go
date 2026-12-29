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
		listenAddr    string
		tokenFD       int
		tokenEnv      string
		oauthClientID string
		useTLS        bool
		tlsCertPath   string
		tlsKeyPath    string
		tlsCertOut    string
		otpMode       string
		sadTTL        time.Duration
		certCacheTTL  time.Duration
		prefetch      bool
	)

	serve := &cobra.Command{
		Use:   "serve",
		Args:  cobra.NoArgs,
		Short: "Avvia il server locale CSC API v2 su loopback",
		Long:  "Avvia un server HTTP/HTTPS locale conforme a CSC API v2.0.0.0 legato esclusivamente\na un indirizzo di loopback e protetto da Bearer token / OAuth2 client_credentials.\nNessun segreto viene scritto su disco o negli argomenti della riga di comando.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if otpMode != "any" && otpMode != "auto" && otpMode != "explicit" {
				return fail(2, "otp_mode", "valore non valido per --otp-mode: usare any, auto oppure explicit")
			}
			if sadTTL < cscMinSADTTL || sadTTL > cscMaxSADTTL {
				return fail(2, "sad_ttl", "valore non valido per --sad-ttl: consentito tra 10s e 5m")
			}
			if certCacheTTL < 0 {
				return fail(2, "cert_cache_ttl", "valore non valido per --cert-cache-ttl: usare una durata >= 0")
			}
			explicitListen := cmd.Flags().Changed("listen")
			var boundListen string
			if explicitListen {
				var err error
				boundListen, err = validateLoopbackListen(listenAddr)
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
			if (tlsCertPath != "") != (tlsKeyPath != "") {
				return fail(2, "tls", "specificare sia --tls-cert sia --tls-key")
			}
			if tlsCertOut != "" && (!useTLS || tlsCertPath != "") {
				return fail(2, "tls", "--tls-cert-out si usa solo con --tls effimero (senza --tls-cert)")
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
				if len(token) < 16 {
					return fail(2, "token", "variabile "+tokenEnv+" mancante o token troppo corto (minimo 16 caratteri)")
				}
			default:
				var err error
				token, err = randomSecretToken()
				if err != nil {
					return err
				}
				autoToken = true
			}

			var logErr func(string)
			if !c.JSON {
				logErr = func(msg string) {
					fmt.Fprintln(c.Err, paint(c.printErrColor, ansiYellow, "attenzione:")+" "+msg)
				}
			}

			cscSrv, err := NewCSCServer(c, CSCServerConfig{
				Token:         token,
				OAuthClientID: oauthClientID,
				OnlyProfile:   c.Profile,
				OTPMode:       otpMode,
				SADTTL:        sadTTL,
				CertCacheTTL:  certCacheTTL,
				LogErr:        logErr,
			})
			if err != nil {
				return err
			}

			profiles, _, err := cscSrv.ExposedProfiles()
			if err != nil {
				return err
			}
			if len(profiles) == 0 {
				return &Error{
					Code:    2,
					Kind:    "profile",
					Message: "nessun profilo di firma configurato da esporre via CSC",
					Hint:    "creare un profilo con aruba-sign profile add NOME --store 1password|keychain",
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
			baseURL := scheme + "://" + ln.Addr().String()
			cscSrv.SetBaseURL(baseURL)

			httpSrv := &http.Server{
				Handler:           cscSrv,
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      120 * time.Second,
				IdleTimeout:       60 * time.Second,
			}

			if err := c.printCSCStartup(baseURL, oauthClientID, token, autoToken, tlsCfg != nil, ephemeralCA, tlsCertOutput, otpMode, sadTTL, certCacheTTL, profiles); err != nil {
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
				return err
			case <-cmd.Context().Done():
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shutdownCtx)
				<-serveErr
				return nil
			}
		},
	}

	f := serve.Flags()
	f.StringVar(&listenAddr, "listen", "", "indirizzo loopback di ascolto (default: prova 127.0.0.1:8080, poi 8443, poi porta libera)")
	f.IntVar(&tokenFD, "token-fd", -1, "descriptor privato >=3 contenente il Bearer token / client_secret")
	f.StringVar(&tokenEnv, "token-env", "", "variabile d'ambiente da cui leggere il Bearer token (opt-in)")
	f.StringVar(&oauthClientID, "oauth2-client-id", cscDefaultOAuthClientID, "client_id per POST /oauth2/token (client_credentials)")
	f.BoolVar(&useTLS, "tls", true, "abilita HTTPS con CA+leaf ECDSA effimeri su loopback (usare --tls=false per HTTP)")
	f.StringVar(&tlsCertPath, "tls-cert", "", "percorso certificato TLS PEM (richiede --tls-key)")
	f.StringVar(&tlsKeyPath, "tls-key", "", "percorso chiave privata TLS PEM (richiede --tls-cert)")
	f.StringVar(&tlsCertOut, "tls-cert-out", "", "scrive il certificato CA pubblico effimero in questo percorso PEM")
	f.Var(choice(&otpMode, "any", "any|auto|explicit"), "otp-mode", "gestione OTP nelle autorizzazioni CSC")
	f.DurationVar(&sadTTL, "sad-ttl", cscDefaultSADTTL, "durata di validità dei token SAD (10s..5m)")
	f.DurationVar(&certCacheTTL, "cert-cache-ttl", cscDefaultCertCacheTTL, "durata cache certificati X.509 (0 disattiva)")
	f.BoolVar(&prefetch, "prefetch", false, "precarica i certificati all'avvio senza consumare OTP")

	root.AddCommand(serve)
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

func (c *CLI) printCSCStartup(baseURL, oauthClientID, token string, autoToken, tlsEnabled, ephemeralCA bool, tlsCertPath, otpMode string, sadTTL, certCacheTTL time.Duration, profiles []string) error {
	if c.JSON {
		out := map[string]any{
			"schema_version":        1,
			"url":                   baseURL,
			"csc_base_url":          baseURL + "/csc/v2",
			"oauth2_token_url":      baseURL + "/oauth2/token",
			"oauth2_client_id":      oauthClientID,
			"auth_mode":             "bearer_or_oauth2_client_credentials",
			"tls":                   tlsEnabled,
			"otp_mode":              otpMode,
			"sad_ttl_seconds":       int(sadTTL.Seconds()),
			"cert_cache_ttl_seconds": int(certCacheTTL.Seconds()),
			"profiles":              profiles,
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
		{"profili esposti", strings.Join(profiles, ", ")},
		{"modalità otp", otpMode},
		{"durata sad", sadTTL.String()},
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
	fmt.Fprintln(c.Err, paint(c.printErrColor, ansiDim, "hint:")+" server CSC attivo su loopback; premere Ctrl-C per fermare")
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
