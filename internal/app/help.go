package app

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

// Version and Commit come from the git tag at build time
// (-ldflags "-X aruba-sign/internal/app.Version=..."). A `go install` build
// falls back to the module version; a plain `go build` stays "dev".
var (
	Version = "dev"
	Commit  = ""
	// Channel is "release" only in the archives built by scripts/dist.sh: a
	// `go build` on a release tag also reports X.Y.Z, but it is still a build
	// from source.
	Channel = ""
)

func init() {
	if Version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		Version = strings.TrimPrefix(info.Main.Version, "v")
	}
}

const exitCodesHelp = `Codici di uscita:
  0    riuscito
  1    errore inatteso, interruzione, stdout chiuso
  2    uso, configurazione o input errati
  3    autenticazione, OTP, lock del profilo, certificato scaduto
  4    errore di rete o esito remoto sconosciuto: non ripetere senza controllare
  5    verifica non valida
  6    verifica indeterminata
  7    batch parziale o manifest non salvato
  8    funzione non supportata
  130  interrotto con Ctrl-C
  143  terminato con SIGTERM`

// usageTemplate is cobra's default template, in Italian.
const usageTemplate = `Uso:{{if .Runnable}}
  {{italian .UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [comando]{{end}}{{if gt (len .Aliases) 0}}

Alias:
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

Esempi:
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}{{$cmds := .Commands}}{{if eq (len .Groups) 0}}

Comandi:{{range $cmds}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{else}}{{range $group := .Groups}}

{{.Title}}{{range $cmds}}{{if (and (eq .GroupID $group.ID) (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if not .AllChildCommandsHaveGroup}}

Altri comandi:{{range $cmds}}{{if (and (eq .GroupID "") (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

Opzioni:
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

Opzioni globali:
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasHelpSubCommands}}

Altri argomenti:{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

Per l'aiuto su un comando: "{{.CommandPath}} [comando] --help".{{end}}
`

// examples holds realistic examples for every command, by command path.
var examples = map[string]string{
	"aruba-sign sign": `  # PDF firmato PAdES, con marca se il profilo ha una TSA
  aruba-sign sign --format pades contratto.pdf
  # firma PAdES di certificazione (DocMDP P=1 nessuna modifica, P=2 moduli e firme, P=3 anche commenti)
  aruba-sign sign --format pades --certify 1 contratto.pdf
  # firma visibile in basso a sinistra della prima pagina
  aruba-sign sign --format pades --rect 36,36,236,96 contratto.pdf
  # più file in una sessione, provando prima senza firmare
  aruba-sign sign --dry-run --json fattura1.xml fattura2.xml`,
	"aruba-sign cosign": `  # aggiunge una firma parallela a un documento già firmato
  aruba-sign cosign contratto.pdf.p7m`,
	"aruba-sign countersign": `  # controfirma la firma indicata (gli ID li mostra inspect)
  aruba-sign countersign --signature S1 contratto.pdf.p7m`,
	"aruba-sign timestamp": `  # marca temporale separata .tsr con il profilo TSA
  aruba-sign timestamp --tsa tsa --format tsr documento.pdf
  # marca dentro il PDF
  aruba-sign timestamp --tsa tsa --format pades documento.pdf`,
	"aruba-sign verify": `  # verifica con le CA di firma attese
  aruba-sign verify --trust-roots ca.pem contratto.pdf.p7m
  # solo integrità, senza rete
  aruba-sign verify --policy integrity --offline contratto.pdf
  # marca .tsr sui dati originali
  aruba-sign verify --policy integrity --data documento.pdf documento.pdf.tsr`,
	"aruba-sign inspect": `  aruba-sign inspect contratto.pdf.p7m
  aruba-sign inspect --json contratto.pdf | jq '.results[0].verification.signatures'`,
	"aruba-sign extract": `  aruba-sign extract --output contratto.pdf contratto.pdf.p7m
  aruba-sign extract --output - fattura.xml.p7m | xmllint --format -`,
	"aruba-sign profile": `  aruba-sign profile list
  aruba-sign profile add personale --store 1password --account mio.1password.com --vault Firma --item "Aruba firma"`,
	"aruba-sign profile list": `  aruba-sign profile list
  aruba-sign profile list --json`,
	"aruba-sign profile add": `  aruba-sign profile add personale --store 1password --account mio.1password.com --vault Firma --item "Aruba firma"
  # credenziali nel portachiavi del sistema, lette da un descriptor privato
  aruba-sign profile add ufficio --store keychain --credentials-fd 3 3< credenziali.json
  # TSA pubblica senza segreti
  aruba-sign profile add tsa --store none --tsa-url https://tsa.example.it/tsa`,
	"aruba-sign profile import-otp":      `  aruba-sign profile import-otp personale --secret-fd 3 3< otp-uri.txt`,
	"aruba-sign profile set-appearances": `  aruba-sign profile set-appearances personale --allow logo,semplice --default logo`,
	"aruba-sign appearance": `  aruba-sign appearance add logo --image firma.png
  aruba-sign appearance list`,
	"aruba-sign appearance add": `  aruba-sign appearance add logo --image firma.png
  aruba-sign appearance add semplice`,
	"aruba-sign appearance list":   `  aruba-sign appearance list`,
	"aruba-sign appearance remove": `  aruba-sign appearance remove logo`,
	"aruba-sign csc": `  # avvia il bridge locale CSC API v2 in HTTPS (porta 8080, poi 8443, poi casuale)
  aruba-sign csc serve
  # approvazione push OOB su Sidetone (1-tap + auto-OTP lato server)
  aruba-sign csc serve --profile personale --sidetone-mode approval --sidetone-token-env SIDETONE_TOKEN`,
	"aruba-sign csc serve": `  # avvia il server locale CSC API v2 in HTTPS con CA effimera e Bearer token
  aruba-sign csc serve --profile personale --otp-mode auto
  # approvazione push Sidetone in locale (polling, nessuna porta esposta)
  aruba-sign csc serve --profile personale --sidetone-mode approval --sidetone-token-env SIDETONE_TOKEN
  # deploy container/Coolify dietro reverse proxy HTTPS con Sidetone webhook callback
  aruba-sign csc serve --allow-non-loopback --listen 0.0.0.0:8080 --tls=false \
    --public-url https://sign.example.com --token-env ARUBA_CSC_TOKEN \
    --env-profile personale --state-dir /tmp \
    --sidetone-mode approval --sidetone-token-env SIDETONE_TOKEN --sidetone-webhook
  # token passati su descriptor privati >= 3, senza segreti in argv
  aruba-sign csc serve --token-fd 3 3< token.txt`,
	"aruba-sign csc healthcheck": `  aruba-sign csc healthcheck --url http://127.0.0.1:8080/healthz`,
	"aruba-sign doctor": `  aruba-sign doctor --profile personale
  aruba-sign doctor --json`,
	"aruba-sign capabilities": `  aruba-sign capabilities --json`,
	"aruba-sign version": `  aruba-sign version
  aruba-sign version --json`,
}

// polishHelp translates cobra's built-in texts, groups the commands and adds
// the examples.
func polishHelp(root *cobra.Command) {
	cobra.EnableCommandSorting = false
	cobra.AddTemplateFunc("italian", func(s string) string { return strings.ReplaceAll(s, "[flags]", "[opzioni]") })
	root.AddGroup(
		&cobra.Group{ID: "sign", Title: "Firma e marca:"},
		&cobra.Group{ID: "verify", Title: "Verifica:"},
		&cobra.Group{ID: "setup", Title: "Configurazione e diagnostica:"},
	)
	for _, cmd := range root.Commands() {
		switch cmd.Name() {
		case "sign", "cosign", "countersign", "timestamp", "csc":
			cmd.GroupID = "sign"
		case "verify", "inspect", "extract":
			cmd.GroupID = "verify"
		default:
			cmd.GroupID = "setup"
		}
	}
	root.SetHelpCommand(&cobra.Command{Use: "help [comando]", Short: "Aiuto su un comando", GroupID: "setup", Run: func(cmd *cobra.Command, args []string) {
		target, _, e := root.Find(args)
		if target == nil || e != nil {
			target = root
		}
		target.Help()
	}})
	root.SetCompletionCommandGroupID("setup")
	root.InitDefaultCompletionCmd()
	root.InitDefaultVersionFlag()
	root.Flags().Lookup("version").Usage = "versione"
	root.SetVersionTemplate("aruba-sign {{.Version}}\n")
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		cmd.SetUsageTemplate(usageTemplate)
		cmd.InitDefaultHelpFlag()
		cmd.Flags().Lookup("help").Usage = "aiuto"
		if ex, ok := examples[cmd.CommandPath()]; ok && cmd.Example == "" {
			cmd.Example = ex
		}
		if cmd.Name() == "completion" {
			cmd.Short = "Completamento automatico per la shell"
			cmd.Long = "Genera lo script di completamento automatico per bash, zsh, fish o PowerShell.\nPer esempio, in zsh: aruba-sign completion zsh > \"${fpath[1]}/_aruba-sign\""
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

var operationShort = map[string]string{
	"sign":        "Firma file (CAdES .p7m o PAdES) senza modificare gli originali",
	"cosign":      "Aggiunge una firma parallela a file già firmati",
	"countersign": "Controfirma una firma esistente",
	"timestamp":   "Aggiunge una marca temporale, separata o nel file",
}

var verifyShort = map[bool]string{
	false: "Verifica firme, controfirme e marche e dice se sono valide",
	true:  "Mostra firme, controfirme e marche, senza giudicare la fiducia",
}

// choiceValue is a string flag limited to a list of values; the list is
// also its placeholder in the help (--format cades|pades).
type choiceValue struct {
	target  *string
	allowed string
}

func choice(target *string, value, allowed string) *choiceValue {
	*target = value
	return &choiceValue{target, allowed}
}

func (v *choiceValue) String() string { return *v.target }
func (v *choiceValue) Type() string   { return v.allowed }

// Set accepts any value: each command checks it and names the valid ones,
// so the error stays the same as before.
func (v *choiceValue) Set(s string) error {
	*v.target = s
	return nil
}

func (c *CLI) versionCommand() *cobra.Command {
	return &cobra.Command{Use: "version", Args: cobra.NoArgs, Short: "Versione, commit e piattaforma", RunE: func(cmd *cobra.Command, args []string) error {
		if c.JSON {
			return c.emit(map[string]any{"schema_version": 1, "version": Version, "commit": Commit, "os": runtime.GOOS, "arch": runtime.GOARCH})
		}
		line := "aruba-sign " + Version
		if Commit != "" {
			line += " (" + Commit + ")"
		}
		return c.say(line + " " + runtime.GOOS + "/" + runtime.GOARCH)
	}}
}

// overview is what bare aruba-sign prints: local data only, no network and
// no vault access.
func (c *CLI) overview() error {
	_, cfg, e := c.config()
	profile := ""
	if e == nil {
		profile = cfg.Default
		if c.Profile != "" {
			profile = c.Profile
		}
	}
	if c.JSON {
		return c.emit(map[string]any{"schema_version": 1, "version": Version, "default_profile": profile, "profiles": len(cfg.Profiles)})
	}
	var b strings.Builder
	fmt.Fprintf(&b, "aruba-sign %s: firma remota Aruba, marche temporali e verifica locale\n\n", Version)
	switch {
	case e != nil:
		fmt.Fprintln(&b, "Configurazione dei profili non leggibile: "+safeError(e))
	case profile == "":
		fmt.Fprintln(&b, "Nessun profilo configurato. Per iniziare:\n  aruba-sign profile add personale --store 1password --account mio.1password.com --vault Firma --item \"Aruba firma\"")
	default:
		fmt.Fprintf(&b, "%s profilo %s (%s)\n", c.outPaint(ansiGreen, "●"), profile, cfg.Profiles[profile].Store)
	}
	fmt.Fprint(&b, `
Comandi principali:
  aruba-sign sign --format pades contratto.pdf       firma un PDF
  aruba-sign sign fattura.xml                        firma CAdES (.p7m)
  aruba-sign timestamp --tsa tsa documento.pdf       marca temporale
  aruba-sign verify --policy integrity file.p7m      verifica una firma
  aruba-sign inspect file.pdf                        mostra firme e marche
  aruba-sign csc serve                               avvia bridge locale CSC API v2
  aruba-sign doctor                                  controlla profilo e certificato

Per l'aiuto su un comando: aruba-sign help <comando>
`)
	return c.say(strings.TrimSuffix(b.String(), "\n"))
}
