package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"
	"golang.org/x/term"
)

const Version = "0.1.1-dev"

type CLI struct {
	ConfigPath, Profile, OutputDir string
	JSON, NonInteractive           bool
	Out, Err                       io.Writer
	emitted                        bool
	clientFactory                  func(string) (*SOAPClient, error)
	tsaFactory                     func(Profile, Credentials) *TSAClient
	revocationFetch                fetchFunc
}

func (c *CLI) fetcher() fetchFunc {
	if c.revocationFetch != nil {
		return c.revocationFetch
	}
	return publicFetch
}

func (c *CLI) soap(endpoint string) (*SOAPClient, error) {
	if c.clientFactory != nil {
		return c.clientFactory(endpoint)
	}
	return NewSOAP(endpoint)
}

type FileResult struct {
	Input        string        `json:"input"`
	Output       string        `json:"output,omitempty"`
	InputSHA256  string        `json:"input_sha256"`
	OutputSHA256 string        `json:"output_sha256,omitempty"`
	Outcome      string        `json:"outcome"`
	Placement    *Placement    `json:"placement,omitempty"`
	Verification *Verification `json:"verification,omitempty"`
	Error        string        `json:"error,omitempty"`
	ErrorKind    string        `json:"error_kind,omitempty"`
	Warnings     []string      `json:"warnings,omitempty"`
}
type Report struct {
	SchemaVersion int          `json:"schema_version"`
	OperationID   string       `json:"operation_id"`
	Operation     string       `json:"operation"`
	Version       string       `json:"version"`
	Backend       string       `json:"backend,omitempty"`
	EvaluatedAt   time.Time    `json:"evaluated_at"`
	TimestampMode string       `json:"timestamp_mode,omitempty"`
	Warnings      []string     `json:"warnings,omitempty"`
	Results       []FileResult `json:"results"`
}

func newReport(op string) Report {
	return Report{SchemaVersion: 1, OperationID: fmt.Sprintf("%d", time.Now().UnixNano()), Operation: op, Version: Version, EvaluatedAt: time.Now().UTC(), Results: []FileResult{}}
}
func (c *CLI) emit(v any) error {
	c.emitted = true
	enc := json.NewEncoder(c.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func Run(ctx context.Context, args []string, out, errout io.Writer) error {
	c := &CLI{Out: out, Err: errout}
	root := &cobra.Command{Use: "aruba-sign", Short: "Firma remota Aruba, marche e verifica locale senza Java", Version: Version, SilenceErrors: true, SilenceUsage: true}
	root.SetOut(out)
	root.SetErr(errout)
	root.SetArgs(args)
	f := root.PersistentFlags()
	f.StringVar(&c.ConfigPath, "config", "", "file configurazione profili")
	f.StringVar(&c.Profile, "profile", "", "profilo di firma")
	f.StringVar(&c.OutputDir, "output-dir", "", "directory output esistente")
	f.BoolVar(&c.JSON, "json", false, "report JSON versionato")
	f.BoolVar(&c.NonInteractive, "non-interactive", false, "non richiedere input interattivo")
	root.AddCommand(c.profileCommand(), c.appearanceCommand(), c.verifyCommand(false), c.verifyCommand(true), c.extractCommand(), c.doctorCommand(), c.capabilitiesCommand())
	for _, op := range []string{"sign", "cosign", "countersign", "timestamp"} {
		root.AddCommand(c.operationCommand(op))
	}
	err := root.ExecuteContext(ctx)
	if err != nil && c.JSON && !c.emitted {
		r := newReport("error")
		r.Results = append(r.Results, FileResult{Outcome: "failed", Error: safeError(err)})
		c.emit(r)
	}
	return err
}
func (c *CLI) selectProfile(name string) (Profile, error) {
	path, e := configPath(c.ConfigPath)
	if e != nil {
		return Profile{}, e
	}
	cfg, e := loadConfig(path)
	if e != nil {
		return Profile{}, e
	}
	if name == "" {
		name = c.Profile
	}
	if name == "" {
		name = cfg.Default
	}
	p, ok := cfg.Profiles[name]
	if !ok {
		return p, fail(2, "profile", "profilo non configurato; usare profile add")
	}
	return p, nil
}
func (c *CLI) profileCommand() *cobra.Command {
	root := &cobra.Command{Use: "profile", Short: "Configura riferimenti ai vault, senza segreti nei file"}
	root.AddCommand(&cobra.Command{Use: "list", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		path, e := configPath(c.ConfigPath)
		if e != nil {
			return e
		}
		cfg, e := loadConfig(path)
		if e != nil {
			return e
		}
		return c.emit(cfg)
	}})
	var p Profile
	var fd int
	var tsaURL string
	add := &cobra.Command{Use: "add NAME", Args: cobra.ExactArgs(1), Short: "Aggiungi profilo 1Password, keychain o senza segreti", RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		if strings.ContainsAny(name, "/\\\r\n") || name == "" {
			return fail(2, "profile", "nome profilo non valido")
		}
		path, e := configPath(c.ConfigPath)
		if e != nil {
			return e
		}
		cfg, e := loadConfig(path)
		if e != nil {
			return e
		}
		if _, ok := cfg.Profiles[name]; ok {
			return fail(2, "profile", "profilo già presente")
		}
		if p.Domain == "" {
			p.Domain = "firma"
		}
		if p.Endpoint == "" {
			p.Endpoint = DefaultEndpoint
		}
		if _, e = NewSOAP(p.Endpoint); e != nil {
			return e
		}
		p.DocumentTransfer = "full"
		p.TSAURL = tsaURL
		if p.Store == "keychain" {
			b, e := c.privateInput(fd, "Credenziali JSON (username, password, otp_uri opzionale): ")
			if e != nil {
				return e
			}
			var secret Credentials
			if json.Unmarshal(b, &secret) != nil || secret.User == "" || secret.Password == "" {
				return fail(2, "credentials", "credenziali JSON non valide")
			}
			if secret.OTPURI != "" {
				if _, e = generateOTP(secret.OTPURI, time.Now()); e != nil {
					return e
				}
			}
			p.Key = name
			b, _ = json.Marshal(secret)
			if e = keyring.Set("aruba-sign", name, string(b)); e != nil {
				return fail(3, "vault", "salvataggio nel vault del sistema non riuscito")
			}
		} else if p.Store == "1password" {
			if p.Account == "" || p.Vault == "" || p.Item == "" {
				return fail(2, "profile", "specificare --account, --vault e --item")
			}
		} else if p.Store == "none" {
			// A public TSA, or a server profile whose credentials arrive
			// with each invocation through --credentials-fd.
		} else {
			return fail(2, "store", "usare 1password, keychain, oppure none (TSA pubblica o profilo server senza segreti)")
		}
		cfg.Profiles[name] = p
		if cfg.Default == "" {
			cfg.Default = name
		}
		if e = saveConfig(path, cfg); e != nil {
			return e
		}
		fmt.Fprintln(c.Out, "Profilo configurato:", name)
		return nil
	}}
	f := add.Flags()
	f.StringVar(&p.Store, "store", "1password", "1password, keychain, oppure none (TSA pubblica o profilo server senza segreti)")
	f.StringVar(&p.Account, "account", "", "account 1Password")
	f.StringVar(&p.Vault, "vault", "", "vault 1Password")
	f.StringVar(&p.Item, "item", "", "item 1Password")
	f.StringVar(&p.UsernameField, "username-field", "username", "campo username")
	f.StringVar(&p.PasswordField, "password-field", "password", "campo password")
	f.StringVar(&p.OTPField, "otp-field", "", "campo OTP opzionale")
	f.UintVar(&p.OTPPeriod, "otp-period", 30, "periodo TOTP in secondi (per evitare finestre in scadenza)")
	f.StringVar(&p.Domain, "domain", "firma", "dominio firma")
	f.StringVar(&p.Certificate, "certificate", "", "ID o fingerprint SHA256 certificato")
	f.StringVar(&p.Endpoint, "endpoint", DefaultEndpoint, "endpoint SOAP Aruba")
	f.StringVar(&tsaURL, "tsa-url", "", "endpoint TSA HTTPS per questo profilo")
	f.IntVar(&fd, "credentials-fd", -1, "descriptor privato >=3 contenente credenziali JSON")
	var seedFD int
	importOTP := &cobra.Command{Use: "import-otp NAME", Short: "Importa un URI TOTP nel vault nativo, senza esportarlo", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		path, e := configPath(c.ConfigPath)
		if e != nil {
			return e
		}
		cfg, e := loadConfig(path)
		if e != nil {
			return e
		}
		p, ok := cfg.Profiles[args[0]]
		if !ok {
			return fail(2, "profile", "profilo non trovato")
		}
		b, e := c.privateInput(seedFD, "URI otpauth://totp: ")
		if e != nil {
			return e
		}
		uri := strings.TrimSpace(string(b))
		if _, e = generateOTP(uri, time.Now()); e != nil {
			return e
		}
		key := args[0] + "/otp"
		if e = keyring.Set("aruba-sign", key, uri); e != nil {
			return fail(3, "vault", "seed non salvato nel vault")
		}
		p.OTPKey = key
		cfg.Profiles[args[0]] = p
		if e = saveConfig(path, cfg); e != nil {
			return e
		}
		fmt.Fprintln(c.Out, "Seed TOTP salvato nel vault del sistema.")
		return nil
	}}
	importOTP.Flags().IntVar(&seedFD, "secret-fd", -1, "descriptor privato contenente URI otpauth")
	var allow, defaultAppearance string
	setAppearances := &cobra.Command{Use: "set-appearances PROFILE", Args: cobra.ExactArgs(1), Short: "Aspetti della firma visibile consentiti e predefinito per un profilo", RunE: func(cmd *cobra.Command, args []string) error {
		path, cfg, e := c.config()
		if e != nil {
			return e
		}
		p, ok := cfg.Profiles[args[0]]
		if !ok {
			return fail(2, "profile", "profilo non configurato")
		}
		names := p.Appearances
		if cmd.Flags().Changed("allow") {
			names = nil
			if allow != "" {
				names = strings.Split(allow, ",")
			}
		}
		if cmd.Flags().Changed("default") {
			p.DefaultAppearance = defaultAppearance
		}
		defaultAppearance = p.DefaultAppearance
		for _, n := range append(slices.Clone(names), defaultAppearance) {
			if _, known := cfg.Appearances[n]; n != "" && !known {
				return fail(2, "appearance", "aspetto della firma non configurato: "+n)
			}
		}
		if defaultAppearance != "" && len(names) > 0 && !slices.Contains(names, defaultAppearance) {
			return fail(2, "appearance", "l'aspetto predefinito deve essere fra quelli consentiti")
		}
		p.Appearances = names
		cfg.Profiles[args[0]] = p
		return saveConfig(path, cfg)
	}}
	setAppearances.Flags().StringVar(&allow, "allow", "", "aspetti consentiti separati da virgola (vuoto = tutti)")
	setAppearances.Flags().StringVar(&defaultAppearance, "default", "", "aspetto usato quando si indica solo --rect")
	root.AddCommand(add, importOTP, setAppearances)
	return root
}

func (c *CLI) config() (string, Config, error) {
	path, e := configPath(c.ConfigPath)
	if e != nil {
		return "", Config{}, e
	}
	cfg, e := loadConfig(path)
	return path, cfg, e
}

func (c *CLI) appearanceCommand() *cobra.Command {
	root := &cobra.Command{Use: "appearance", Short: "Aspetti della firma visibile PAdES (es. con logo)"}
	var image string
	add := &cobra.Command{Use: "add NAME", Args: cobra.ExactArgs(1), Short: "Aggiungi un aspetto, con o senza immagine", RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		if name == "" || strings.ContainsAny(name, ",/\\\r\n ") {
			return fail(2, "appearance", "nome aspetto non valido")
		}
		path, cfg, e := c.config()
		if e != nil {
			return e
		}
		if _, ok := cfg.Appearances[name]; ok {
			return fail(2, "appearance", "aspetto già presente")
		}
		preset := AppearancePreset{}
		if image != "" {
			if preset.Image, e = filepath.Abs(image); e != nil {
				return e
			}
			if _, e = readAppearanceImage(preset.Image); e != nil {
				return e
			}
		}
		if cfg.Appearances == nil {
			cfg.Appearances = map[string]AppearancePreset{}
		}
		cfg.Appearances[name] = preset
		return saveConfig(path, cfg)
	}}
	add.Flags().StringVar(&image, "image", "", "immagine PNG o JPEG (massimo 1 MB)")
	list := &cobra.Command{Use: "list", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		_, cfg, e := c.config()
		if e != nil {
			return e
		}
		return c.emit(cfg.Appearances)
	}}
	remove := &cobra.Command{Use: "remove NAME", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		path, cfg, e := c.config()
		if e != nil {
			return e
		}
		if _, ok := cfg.Appearances[args[0]]; !ok {
			return fail(2, "appearance", "aspetto non configurato")
		}
		for _, p := range cfg.Profiles {
			if p.DefaultAppearance == args[0] || slices.Contains(p.Appearances, args[0]) {
				return fail(2, "appearance", "aspetto usato da un profilo: aggiornare prima profile set-appearances")
			}
		}
		delete(cfg.Appearances, args[0])
		return saveConfig(path, cfg)
	}}
	root.AddCommand(add, list, remove)
	return root
}
func (c *CLI) privateInput(fd int, prompt string) ([]byte, error) {
	if fd >= 0 {
		return readFD(fd)
	}
	if c.NonInteractive || !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, fail(2, "input", "serve input privato da terminale o file descriptor")
	}
	fmt.Fprint(c.Err, prompt)
	b, e := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(c.Err)
	if e != nil {
		return nil, fail(3, "input", "input privato non leggibile")
	}
	return b, nil
}
func (c *CLI) verifyCommand(inspect bool) *cobra.Command {
	name := "verify"
	if inspect {
		name = "inspect"
	}
	var policy, roots, dataPath string
	var offline bool
	cmd := &cobra.Command{Use: name + " FILE...", Args: cobra.MinimumNArgs(1), Short: "Verifica firme, controfirme e marche localmente", RunE: func(cmd *cobra.Command, args []string) error {
		if !inspect && policy != "integrity" && policy != "trusted" {
			return fail(8, "policy", "policy non supportata; qualified non implementata")
		}
		if !inspect && policy == "trusted" && roots == "" {
			return fail(2, "roots", "la policy trusted richiede --trust-roots con CA di firma esplicite")
		}
		pool, e := LoadRoots(roots)
		if e != nil {
			return e
		}
		opts := VerifyOptions{Policy: policy, Offline: offline, Roots: pool}
		if inspect {
			opts.Policy = "integrity"
			opts.Offline = true
		}
		if dataPath != "" {
			opts.Data, e = readLimited(dataPath)
			if e != nil {
				return e
			}
			opts.HasData = true
		}
		report := newReport(name)
		code := 0
		for _, path := range args {
			data, e := readLimited(path)
			if e != nil {
				return e
			}
			r, e := Verify(cmd.Context(), data, opts)
			f := FileResult{Input: path, InputSHA256: fingerprint(data), Outcome: r.Outcome, Verification: &r}
			if e != nil {
				r.Outcome = "invalid"
				f.Error = safeError(e)
				f.Outcome = "invalid"
				f.ErrorKind = "verification"
				if ae, ok := e.(*Error); ok {
					f.ErrorKind = ae.Kind
				}
				if ExitCode(e) != 5 {
					f.Verification = nil
					f.Outcome = "failed"
				}
				if code == 0 || ExitCode(e) != 6 {
					code = ExitCode(e)
				}
			} else if r.Outcome == "invalid" || r.Outcome == "unsigned" {
				code = 5
			} else if r.Outcome == "indeterminate" && code == 0 {
				code = 6
			}
			report.Results = append(report.Results, f)
		}
		if e = c.printReport(report); e != nil {
			return e
		}
		if code != 0 && !(inspect && code == 6) {
			return fail(code, "verification", "verifica non interamente soddisfatta; vedere il report")
		}
		return nil
	}}
	f := cmd.Flags()
	f.StringVar(&policy, "policy", "trusted", "integrity oppure trusted (qualified non implementata)")
	f.BoolVar(&offline, "offline", false, "non contattare OCSP/CRL")
	f.StringVar(&roots, "trust-roots", "", "trust store PEM esplicito")
	f.StringVar(&dataPath, "data", "", "dati originali per TSR/CMS detached")
	return cmd
}
func (c *CLI) extractCommand() *cobra.Command {
	var output string
	cmd := &cobra.Command{Use: "extract FILE", Args: cobra.ExactArgs(1), Short: "Estrai contenuto CAdES o TSD senza eseguirlo", RunE: func(cmd *cobra.Command, args []string) error {
		if output == "" {
			return fail(2, "output", "specificare --output")
		}
		b, e := readLimited(args[0])
		if e != nil {
			return e
		}
		var content []byte
		if sd, e := parseCMS(b); e == nil {
			if !sd.Content.Type.Equal(pkcs7.OIDData) {
				return fail(8, "content_type", "extract accetta solo CMS documentali id-data")
			}
			content, e = contentBytes(sd)
			if e != nil {
				return e
			}
		} else {
			content, _, e = parseTSD(b)
			if e != nil {
				return e
			}
		}
		if e = publish(output, content); e != nil {
			return e
		}
		fmt.Fprintln(c.Out, output)
		return nil
	}}
	cmd.Flags().StringVar(&output, "output", "", "percorso output nuovo")
	return cmd
}
func (c *CLI) printReport(r Report) error {
	if c.JSON {
		return c.emit(r)
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(c.Out, "attenzione: "+w)
	}
	for _, f := range r.Results {
		fmt.Fprintf(c.Out, "%s: %s", f.Input, f.Outcome)
		if f.Output != "" {
			fmt.Fprintf(c.Out, " → %s", f.Output)
		}
		fmt.Fprintln(c.Out)
		if f.Placement != nil {
			fmt.Fprintf(c.Out, "  pagina %d, riquadro %s\n", f.Placement.Page, f.Placement.rect())
		}
		if f.Error != "" {
			fmt.Fprintln(c.Out, "  "+f.Error)
		}
		if f.Verification != nil {
			fmt.Fprintf(c.Out, "  formato=%s policy=%s firme=%d\n", f.Verification.Format, f.Verification.Policy, signatureCount(f.Verification.Signatures))
			var printSignatures func([]SignatureReport, string)
			printSignatures = func(ss []SignatureReport, indent string) {
				for _, s := range ss {
					fmt.Fprintf(c.Out, "%sfirma %s %s (marche=%d)\n", indent, s.ID, s.Subject, len(s.Timestamps))
					c.printChecks(indent+"  ", s.Checks)
					for _, t := range s.Timestamps {
						c.printChecks(indent+"  marca: ", t.Checks)
					}
					for _, w := range s.Warnings {
						fmt.Fprintln(c.Out, indent+"  attenzione: "+w)
					}
					printSignatures(s.CounterSignatures, indent+"  contro")
				}
			}
			c.printChecks("  ", f.Verification.Checks)
			for _, t := range f.Verification.Timestamps {
				c.printChecks("  marca: ", t.Checks)
			}
			printSignatures(f.Verification.Signatures, "  ")
			for _, w := range f.Verification.Warnings {
				fmt.Fprintln(c.Out, "  "+w)
			}
		}
	}
	return nil
}

// printChecks names the checks that failed or could not be decided, so a
// text report never says invalid without saying why.
func (c *CLI) printChecks(prefix string, checks map[string]Check) {
	var failed, unknown []string
	for k, v := range checks {
		switch v {
		case Failed:
			failed = append(failed, k)
		case Unknown:
			unknown = append(unknown, k)
		}
	}
	sort.Strings(failed)
	sort.Strings(unknown)
	if len(failed) > 0 {
		fmt.Fprintln(c.Out, prefix+"non superati: "+strings.Join(failed, ", "))
	}
	if len(unknown) > 0 {
		fmt.Fprintln(c.Out, prefix+"non determinati: "+strings.Join(unknown, ", "))
	}
}
func (c *CLI) doctorCommand() *cobra.Command {
	return &cobra.Command{Use: "doctor", Args: cobra.NoArgs, Short: "Controlla profilo e certificato senza generare OTP", RunE: func(cmd *cobra.Command, args []string) error {
		p, e := c.selectProfile("")
		if e != nil {
			return e
		}
		creds, e := p.Load(cmd.Context())
		if e != nil {
			return e
		}
		client, e := c.soap(p.Endpoint)
		if e != nil {
			return e
		}
		cert, e := client.Certificate(cmd.Context(), creds, p.Certificate)
		if e != nil {
			return e
		}
		out := map[string]any{"schema_version": 1, "backend": "arss-soap", "certificate_id": cert.ID, "certificate_sha256": fingerprint(cert.Cert.Raw), "not_after": cert.Cert.NotAfter, "otp_generated": false, "tsa_configured": p.TSAURL != "", "document_transfer": "full"}
		if client.ClockSkewKnown {
			out["clock_skew_seconds"] = int(client.ClockSkew.Seconds())
		}
		if w := clockSkewWarning(client); w != "" {
			out["warnings"] = []string{w}
		}
		return c.emit(out)
	}}
}
func (c *CLI) capabilitiesCommand() *cobra.Command {
	return &cobra.Command{Use: "capabilities", Args: cobra.NoArgs, Short: "Capacità implementate; non effettua firme di prova", RunE: func(cmd *cobra.Command, args []string) error {
		return c.emit(map[string]any{"schema_version": 1, "version": Version, "backend": "arss-soap", "document_transfer": "full", "implemented": []string{"cades", "pades", "pades-placements", "batch", "cosign-cades", "cosign-pades", "countersign-cades", "timestamp-tsr", "timestamp-tsd", "timestamp-cades", "timestamp-pades", "inspect", "extract", "verify-integrity", "verify-trusted", "1password", "keychain", "native-totp", "credentials-fd"}, "unsupported": []string{"qualified", "hash-only-sign", "lt-lta", "pades-countersign", "pdf-semantic-revision-validation"}, "account_entitlements": "not_probed", "timestamp_off": "unsupported"})
	}}
}
