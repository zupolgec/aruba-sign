package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"
)

type CLI struct {
	ConfigPath, Profile, OutputDir string
	JSON, NonInteractive           bool
	Color                          string
	noColor                        bool
	In                             io.Reader
	Out, Err                       io.Writer
	emitted                        atomic.Bool
	started, stdinUsed             bool
	outColor                       bool
	// Set by scanGlobalFlags before the command runs and read-only after:
	// Main prints errors from these, or from mode once the parser has read
	// the flags, while the command may still be running.
	printJSON, printErrColor bool
	mode                     atomic.Pointer[printMode]
	echo                     echoGuard
	ctx                      context.Context
	cleanupMu                sync.Mutex
	cleanups                 map[int]func()
	cleanupID                int
	clientFactory            func(string) (*SOAPClient, error)
	tsaFactory               func(Profile, Credentials) *TSAClient
	revocationFetch          fetchFunc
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
	DocMDP        int          `json:"doc_mdp,omitempty"`
	Warnings      []string     `json:"warnings,omitempty"`
	Results       []FileResult `json:"results"`
}

func newReport(op string) Report {
	return Report{SchemaVersion: 1, OperationID: fmt.Sprintf("%d", time.Now().UnixNano()), Operation: op, Version: Version, EvaluatedAt: time.Now().UTC(), Results: []FileResult{}}
}
func (c *CLI) emit(v any) error {
	enc := json.NewEncoder(c.Out)
	// Pretty for people, compact in pipes.
	if isTerminal(c.Out) {
		enc.SetIndent("", "  ")
	}
	if e := enc.Encode(v); e != nil {
		return stdoutError(e)
	}
	c.emitted.Store(true)
	return nil
}

// Run executes the command line without printing the final error: tests and
// embedders decide how to show it. The binary uses Main.
func Run(ctx context.Context, args []string, out, errout io.Writer) error {
	c := &CLI{In: os.Stdin, Out: out, Err: errout}
	c.scanGlobalFlags(args)
	return c.run(ctx, args)
}
func (c *CLI) run(ctx context.Context, args []string) error {
	c.ctx = ctx
	root := &cobra.Command{Use: "aruba-sign", Short: "Firma remota Aruba, marche e verifica locale senza Java", Version: Version, SilenceErrors: true, SilenceUsage: true,
		Long: "Firma file con la firma remota Aruba (CAdES .p7m o PAdES), aggiunge marche temporali\ne verifica localmente firme, controfirme e marche. I segreti restano nel vault\n(1Password o portachiavi del sistema) e non passano mai dalla riga di comando.\n\n" + exitCodesHelp,
		Args: unknownSubcommand,
		RunE: func(cmd *cobra.Command, args []string) error { return c.overview() },
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			c.started = true
			// Validate the value given, before --no-color can hide it.
			validColor := c.Color == "auto" || c.Color == "always" || c.Color == "never"
			c.storeParsedMode()
			if !validColor {
				return &Error{Code: 2, Kind: "usage", Message: "valore non valido per --color: usare auto, always, never"}
			}
			c.setColors(c.Color)
			c.updateNotice(cmd, time.Now())
			return nil
		}}
	// Help and version go through here: a write that fails is an error.
	helpOut := &errWriter{w: c.Out}
	root.SetOut(helpOut)
	root.SetErr(c.Err)
	root.SetArgs(args)
	f := root.PersistentFlags()
	f.StringVar(&c.ConfigPath, "config", "", "file configurazione profili")
	f.StringVar(&c.Profile, "profile", "", "profilo di firma")
	f.StringVar(&c.OutputDir, "output-dir", "", "directory output esistente")
	f.BoolVar(&c.JSON, "json", false, "report JSON versionato")
	f.BoolVar(&c.NonInteractive, "no-input", false, "non chiedere mai input (anche con ARUBA_SIGN_NO_INPUT o CI)")
	f.BoolVar(&c.NonInteractive, "non-interactive", false, "come --no-input")
	f.MarkHidden("non-interactive")
	f.Var(choice(&c.Color, "auto", "auto|always|never"), "color", "colori")
	f.BoolVar(&c.noColor, "no-color", false, "come --color=never")
	root.AddCommand(c.profileCommand(), c.appearanceCommand(), c.cscCommand(), c.verifyCommand(false), c.verifyCommand(true), c.extractCommand(), c.doctorCommand(), c.capabilitiesCommand(), c.versionCommand(), c.skillCommand(), c.upgradeCommand())
	for _, op := range []string{"sign", "cosign", "countersign", "timestamp"} {
		root.AddCommand(c.operationCommand(op))
	}
	polishHelp(root)
	cmd, err := root.ExecuteContextC(ctx)
	if helpOut.err != nil && (err == nil || !c.started) {
		c.storeParsedMode()
		return stdoutError(helpOut.err)
	}
	if err == nil || c.started {
		return err
	}
	// The flags were parsed when the failure came later (wrong arguments):
	// print in the mode they asked for. When the parser stopped, read the
	// arguments again knowing which flags of that command take a value.
	if !flagParseError(err) {
		c.storeParsedMode()
	} else {
		c.scanFlags(args, func(name string) bool {
			f := cmd.Flags().Lookup(name)
			if f == nil && len(name) == 1 {
				f = cmd.Flags().ShorthandLookup(name)
			}
			return f != nil && f.NoOptDefVal == ""
		})
		c.mode.Store(&printMode{json: c.printJSON, errColor: c.printErrColor})
	}
	if brokenPipe(err) {
		return stdoutError(err)
	}
	if _, ok := err.(*Error); !ok {
		err = usageError(cmd, err)
	}
	return err
}

// say prints a one-line text result and reports a failed write.
func (c *CLI) say(line string) error {
	if _, e := fmt.Fprintln(c.Out, line); e != nil {
		return stdoutError(e)
	}
	return nil
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "nessuno"
	}
	return s
}

func (c *CLI) storeParsedMode() {
	if c.noColor {
		c.Color = "never"
	}
	c.mode.Store(&printMode{json: c.JSON, errColor: colorEnabled(c.Color, isTerminal(c.Err), os.Getenv)})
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
	root := &cobra.Command{Use: "profile", Short: "Profili di firma: riferimenti ai vault, senza segreti nei file", Args: unknownSubcommand, RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() }}
	root.AddCommand(&cobra.Command{Use: "list", Aliases: []string{"ls"}, Args: cobra.NoArgs, Short: "Elenca i profili e quello predefinito", RunE: func(cmd *cobra.Command, args []string) error {
		path, e := configPath(c.ConfigPath)
		if e != nil {
			return e
		}
		cfg, e := loadConfig(path)
		if e != nil {
			return e
		}
		// The TSA address may carry a token in its query: never print it.
		for name, profile := range cfg.Profiles {
			profile.TSAURL = redactURL(profile.TSAURL)
			cfg.Profiles[name] = profile
		}
		if c.JSON {
			return c.emit(cfg)
		}
		if len(cfg.Profiles) == 0 {
			return c.hintEmpty("nessun profilo; per crearne uno: aruba-sign profile add NOME --store 1password|keychain|env|none")
		}
		var rows [][]string
		for _, name := range slices.Sorted(maps.Keys(cfg.Profiles)) {
			p := cfg.Profiles[name]
			def := ""
			if name == cfg.Default {
				def = "predefinito"
			}
			rows = append(rows, []string{name, p.Store, def, p.TSAURL})
		}
		return c.printTable([]string{"profilo", "archivio", "", "tsa"}, rows)
	}})
	var p Profile
	var fd int
	var tsaURL string
	add := &cobra.Command{Use: "add NAME", Args: cobra.ExactArgs(1), Short: "Aggiungi profilo 1Password, keychain o senza segreti", RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		if cmd.Flags().Changed("credentials-fd") && fd < 3 {
			return fail(2, "credentials_fd", "valore non valido per --credentials-fd: usare un descriptor privato >= 3")
		}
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
		p.DocumentTransfer = "hash_only"
		if tsaURL != "" {
			if e := checkTSAURL(tsaURL); e != nil {
				return e
			}
		}
		p.TSAURL = tsaURL
		if p.Store == "keychain" {
			b, e := c.privateInput(fd, "Credenziali JSON (username, password, otp_uri opzionale): ", "--credentials-fd")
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
		} else if p.Store == "env" {
			if p.UsernameEnv == "" {
				p.UsernameEnv = "ARUBA_USERNAME"
			}
			if p.PasswordEnv == "" {
				p.PasswordEnv = "ARUBA_PASSWORD"
			}
			if !validEnvVarName(p.UsernameEnv) || !validEnvVarName(p.PasswordEnv) || (p.OTPUriEnv != "" && !validEnvVarName(p.OTPUriEnv)) {
				return fail(2, "profile", "specificare nomi validi di variabili d'ambiente per --username-env, --password-env e --otp-uri-env (mai i valori segreti)")
			}
			// Clear 1Password default field names so the saved profile stays clean.
			p.UsernameField, p.PasswordField = "", ""
		} else if p.Store == "none" {
			// A public TSA, or a server profile whose credentials arrive
			// with each invocation through --credentials-fd.
		} else {
			return fail(2, "store", "valore non valido per --store: usare 1password, keychain, env, oppure none (TSA pubblica o profilo server senza segreti)")
		}
		cfg.Profiles[name] = p
		if cfg.Default == "" {
			cfg.Default = name
		}
		if e = saveConfig(path, cfg); e != nil {
			return e
		}
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "profile": name, "store": p.Store})
		}
		return c.say("Profilo configurato: " + name)
	}}
	f := add.Flags()
	f.Var(choice(&p.Store, "1password", "1password|keychain|env|none"), "store", "dove stanno i segreti (env per container headless, none per TSA pubblica o profilo server)")
	f.StringVar(&p.Account, "account", "", "account 1Password")
	f.StringVar(&p.Vault, "vault", "", "vault 1Password")
	f.StringVar(&p.Item, "item", "", "item 1Password")
	f.StringVar(&p.UsernameField, "username-field", "username", "campo username")
	f.StringVar(&p.PasswordField, "password-field", "password", "campo password")
	f.StringVar(&p.OTPField, "otp-field", "", "campo OTP opzionale")
	f.StringVar(&p.UsernameEnv, "username-env", "", "nome variabile d'ambiente username per --store env (default ARUBA_USERNAME)")
	f.StringVar(&p.PasswordEnv, "password-env", "", "nome variabile d'ambiente password per --store env (default ARUBA_PASSWORD)")
	f.StringVar(&p.OTPUriEnv, "otp-uri-env", "", "nome variabile d'ambiente URI otpauth://totp opzionale per --store env")
	f.UintVar(&p.OTPPeriod, "otp-period", 30, "periodo TOTP in secondi (per evitare finestre in scadenza)")
	f.StringVar(&p.Domain, "domain", "firma", "dominio firma")
	f.StringVar(&p.Certificate, "certificate", "", "ID o fingerprint SHA256 certificato")
	f.StringVar(&p.Endpoint, "endpoint", DefaultEndpoint, "endpoint SOAP Aruba")
	f.StringVar(&tsaURL, "tsa-url", "", "endpoint TSA HTTPS per questo profilo")
	f.IntVar(&fd, "credentials-fd", -1, "descriptor privato >=3 contenente credenziali JSON")
	var seedFD int
	importOTP := &cobra.Command{Use: "import-otp NAME", Short: "Importa un URI TOTP nel vault nativo, senza esportarlo", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("secret-fd") && seedFD < 3 {
			return fail(2, "secret_fd", "valore non valido per --secret-fd: usare un descriptor privato >= 3")
		}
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
		b, e := c.privateInput(seedFD, "URI otpauth://totp: ", "--secret-fd")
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
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "profile": args[0], "otp_stored": true})
		}
		return c.say("Seed TOTP salvato nel vault del sistema.")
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
		if e = saveConfig(path, cfg); e != nil {
			return e
		}
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "profile": args[0], "appearances": orEmpty(names), "default_appearance": defaultAppearance})
		}
		allowed := "tutti"
		if len(names) > 0 {
			allowed = strings.Join(names, ", ")
		}
		return c.say("Aspetti del profilo " + args[0] + ": " + allowed + "; predefinito: " + orNone(defaultAppearance))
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
	root := &cobra.Command{Use: "appearance", Short: "Aspetti della firma visibile PAdES (es. con logo)", Args: unknownSubcommand, RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() }}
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
		if e = saveConfig(path, cfg); e != nil {
			return e
		}
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "appearance": name, "image": preset.Image})
		}
		return c.say("Aspetto aggiunto: " + name)
	}}
	add.Flags().StringVar(&image, "image", "", "immagine PNG o JPEG (massimo 1 MB)")
	list := &cobra.Command{Use: "list", Aliases: []string{"ls"}, Args: cobra.NoArgs, Short: "Elenca gli aspetti configurati", RunE: func(cmd *cobra.Command, args []string) error {
		_, cfg, e := c.config()
		if e != nil {
			return e
		}
		if c.JSON {
			if cfg.Appearances == nil {
				cfg.Appearances = map[string]AppearancePreset{}
			}
			return c.emit(cfg.Appearances)
		}
		if len(cfg.Appearances) == 0 {
			return c.hintEmpty("nessun aspetto; per crearne uno: aruba-sign appearance add NOME --image firma.png")
		}
		var rows [][]string
		for _, name := range slices.Sorted(maps.Keys(cfg.Appearances)) {
			rows = append(rows, []string{name, cfg.Appearances[name].Image})
		}
		return c.printTable([]string{"aspetto", "immagine"}, rows)
	}}
	remove := &cobra.Command{Use: "remove NAME", Aliases: []string{"rm"}, Args: cobra.ExactArgs(1), Short: "Elimina un aspetto non usato dai profili", RunE: func(cmd *cobra.Command, args []string) error {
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
		if e = saveConfig(path, cfg); e != nil {
			return e
		}
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "appearance": args[0], "removed": true})
		}
		return c.say("Aspetto eliminato: " + args[0])
	}}
	root.AddCommand(add, list, remove)
	return root
}

// privateInput reads a secret from a private descriptor, or asks for it on
// the terminal when prompting is allowed; otherwise it names the flag to use.
func (c *CLI) privateInput(fd int, prompt, flag string) ([]byte, error) {
	if fd >= 0 {
		return readFD(fd)
	}
	if !c.canPrompt() {
		return nil, &Error{Code: 2, Kind: "input", Message: "serve un input privato e qui non si può chiedere", Hint: "passarlo con " + flag + " N (descriptor privato >= 3)"}
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	fmt.Fprint(c.Err, prompt)
	b, e := c.readSecret(ctx, c.In.(*os.File))
	fmt.Fprintln(c.Err)
	if ctx.Err() != nil {
		return nil, &Error{Code: 1, Kind: "cancelled", Message: "inserimento annullato"}
	}
	if e != nil {
		return nil, fail(3, "input", "input privato non leggibile")
	}
	return b, nil
}

// readInput reads a file argument; "-" is standard input, usable once.
func (c *CLI) readInput(path string) ([]byte, error) {
	if path != "-" {
		return readLimited(path)
	}
	if c.stdinUsed {
		return nil, fail(2, "input", "lo standard input (-) si può usare una sola volta per comando")
	}
	c.stdinUsed = true
	in := c.In
	if in == nil {
		in = os.Stdin
	}
	if isTerminal(in) && !c.JSON {
		fmt.Fprintln(c.Err, paint(c.printErrColor, ansiDim, "hint:")+" lettura dallo standard input; terminare con Ctrl-D")
	}
	b, e := io.ReadAll(io.LimitReader(in, 20_000_001))
	if e != nil || len(b) > 20_000_000 {
		return nil, fail(2, "input", "lettura dello standard input incompleta o oltre 20 MB")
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
	cmd := &cobra.Command{Use: name + " FILE...", Args: cobra.MinimumNArgs(1), Short: verifyShort[inspect], RunE: func(cmd *cobra.Command, args []string) error {
		if inspect && cmd.Flags().Changed("policy") {
			return &Error{Code: 2, Kind: "usage", Message: "inspect non usa --policy", Hint: "per verificare con una policy usare aruba-sign verify --policy integrity|trusted"}
		}
		if !inspect && policy == "qualified" {
			return fail(8, "policy", "policy qualified non implementata: usare integrity o trusted")
		}
		if !inspect && policy != "integrity" && policy != "trusted" {
			return &Error{Code: 2, Kind: "usage", Message: "valore non valido per --policy: usare integrity o trusted"}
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
		// Refuse a second "-" before reading the first, which may never end.
		dashes := 0
		for _, a := range append([]string{dataPath}, args...) {
			if a == "-" {
				dashes++
			}
		}
		if dashes > 1 {
			return fail(2, "input", "lo standard input (-) si può usare una sola volta per comando")
		}
		if dataPath != "" {
			opts.Data, e = c.readInput(dataPath)
			if e != nil {
				return e
			}
			opts.HasData = true
		}
		report := newReport(name)
		code := 0
		for _, path := range args {
			data, e := c.readInput(path)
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
	f.Var(choice(&policy, "trusted", "integrity|trusted"), "policy", "solo integrità, o anche fiducia nelle CA indicate (qualified non implementata)")
	f.BoolVar(&offline, "offline", false, "non contattare OCSP/CRL")
	f.StringVar(&roots, "trust-roots", "", "trust store PEM esplicito")
	f.StringVar(&dataPath, "data", "", "dati originali per TSR/CMS detached")
	return cmd
}
func (c *CLI) extractCommand() *cobra.Command {
	var output string
	cmd := &cobra.Command{Use: "extract FILE", Args: cobra.ExactArgs(1), Short: "Estrae il contenuto di un .p7m o .tsd, senza eseguirlo", RunE: func(cmd *cobra.Command, args []string) error {
		if output == "" {
			return fail(2, "output", "specificare --output")
		}
		b, e := c.readInput(args[0])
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
		if output == "-" {
			if _, e = c.Out.Write(content); e != nil {
				return stdoutError(e)
			}
			return nil
		}
		if e = publish(output, content); e != nil {
			return e
		}
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "output": output, "output_sha256": fingerprint(content)})
		}
		return c.say(output)
	}}
	cmd.Flags().StringVar(&output, "output", "", "percorso output nuovo, oppure - per lo standard output")
	return cmd
}
func (c *CLI) printReport(r Report) error {
	if c.JSON {
		return c.emit(r)
	}
	// Every line of the text report goes through one writer that remembers
	// the first failure, so a lost report is an error and not a silent 0.
	w := &errWriter{w: c.Out}
	original := c.Out
	c.Out = w
	defer func() { c.Out = original }()
	c.printText(r)
	if w.err != nil {
		return stdoutError(w.err)
	}
	c.emitted.Store(true)
	return nil
}

type errWriter struct {
	w   io.Writer
	err error
}

func (w *errWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, e := w.w.Write(p)
	w.err = e
	return n, e
}

func docMDPDescription(p int) string {
	switch p {
	case 1:
		return "nessuna modifica"
	case 2:
		return "moduli e firme"
	case 3:
		return "moduli, firme e commenti"
	default:
		return ""
	}
}

func (c *CLI) printText(r Report) {
	if r.DocMDP > 0 {
		fmt.Fprintf(c.Out, "certificazione PAdES: DocMDP P=%d (%s)\n", r.DocMDP, docMDPDescription(r.DocMDP))
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(c.Out, c.outPaint(ansiYellow, "attenzione:")+" "+w)
	}
	for _, f := range r.Results {
		fmt.Fprintf(c.Out, "%s: %s", f.Input, c.outPaint(outcomeStyle(f.Outcome)+ansiBold, f.Outcome))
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
					extra := ""
					if s.DocMDP > 0 {
						extra = fmt.Sprintf(", certificazione P=%d", s.DocMDP)
					}
					fmt.Fprintf(c.Out, "%sfirma %s %s (marche=%d%s)\n", indent, s.ID, s.Subject, len(s.Timestamps), extra)
					c.printChecks(indent+"  ", s.Checks)
					for _, t := range s.Timestamps {
						c.printChecks(indent+"  marca: ", t.Checks)
					}
					for _, w := range s.Warnings {
						fmt.Fprintln(c.Out, indent+"  "+c.outPaint(ansiYellow, "attenzione:")+" "+w)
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
		for _, w := range f.Warnings {
			fmt.Fprintln(c.Out, "  "+c.outPaint(ansiYellow, "attenzione:")+" "+w)
		}
	}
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
		fmt.Fprintln(c.Out, prefix+c.outPaint(ansiRed, "non superati:")+" "+strings.Join(failed, ", "))
	}
	if len(unknown) > 0 {
		fmt.Fprintln(c.Out, prefix+c.outPaint(ansiYellow, "non determinati:")+" "+strings.Join(unknown, ", "))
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
		out := map[string]any{"schema_version": 1, "backend": "arss-soap", "certificate_id": cert.ID, "certificate_sha256": fingerprint(cert.Cert.Raw), "not_after": cert.Cert.NotAfter, "otp_generated": false, "tsa_configured": p.TSAURL != "", "document_transfer": "hash_only"}
		if client.ClockSkewKnown {
			out["clock_skew_seconds"] = int(client.ClockSkew.Seconds())
		}
		w := clockSkewWarning(client)
		if w != "" {
			out["warnings"] = []string{w}
		}
		if c.JSON {
			return c.emit(out)
		}
		rows := [][]string{
			{"certificato", cert.ID},
			{"impronta sha256", fingerprint(cert.Cert.Raw)},
			{"scadenza", cert.Cert.NotAfter.Local().Format("2006-01-02 15:04")},
			{"tsa configurata", yesNo(p.TSAURL != "")},
		}
		if client.ClockSkewKnown {
			rows = append(rows, []string{"scarto orologio", fmt.Sprintf("%d s", int(client.ClockSkew.Seconds()))})
		}
		if e := c.printTable(nil, rows); e != nil {
			return e
		}
		if w != "" {
			fmt.Fprintln(c.Err, paint(c.printErrColor, ansiYellow, "warning:")+" "+w)
		}
		return nil
	}}
}
func (c *CLI) capabilitiesCommand() *cobra.Command {
	return &cobra.Command{Use: "capabilities", Args: cobra.NoArgs, Short: "Capacità implementate; non effettua firme di prova", RunE: func(cmd *cobra.Command, args []string) error {
		implemented := []string{"cades", "pades", "pades-certify", "pades-placements", "hash-only-sign", "batch", "cosign-cades", "cosign-pades", "countersign-cades", "csc-api-v2", "timestamp-tsr", "timestamp-tsd", "timestamp-cades", "timestamp-pades", "inspect", "extract", "verify-integrity", "verify-trusted", "1password", "keychain", "native-totp", "credentials-fd"}
		unsupported := []string{"qualified", "lt-lta", "pades-countersign", "pdf-semantic-revision-validation"}
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "version": Version, "backend": "arss-soap", "document_transfer": "hash_only", "implemented": implemented, "unsupported": unsupported, "account_entitlements": "not_probed", "timestamp_off": "unsupported"})
		}
		var rows [][]string
		for _, f := range implemented {
			rows = append(rows, []string{f, "implementata"})
		}
		for _, f := range unsupported {
			rows = append(rows, []string{f, "non supportata"})
		}
		return c.printTable([]string{"funzione", "stato"}, rows)
	}}
}
