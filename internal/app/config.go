package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/zalando/go-keyring"
)

type Profile struct {
	Store            string `json:"store"`
	Account          string `json:"account,omitempty"`
	Vault            string `json:"vault,omitempty"`
	Item             string `json:"item,omitempty"`
	UsernameField    string `json:"username_field,omitempty"`
	PasswordField    string `json:"password_field,omitempty"`
	OTPField         string `json:"otp_field,omitempty"`
	UsernameEnv      string `json:"username_env,omitempty"`
	PasswordEnv      string `json:"password_env,omitempty"`
	OTPUriEnv        string `json:"otp_uri_env,omitempty"`
	OTPKey           string `json:"otp_key,omitempty"`
	OTPPeriod        uint   `json:"otp_period,omitempty"`
	Domain           string `json:"domain,omitempty"`
	Endpoint         string `json:"endpoint,omitempty"`
	Certificate      string `json:"certificate,omitempty"`
	DocumentTransfer string `json:"document_transfer,omitempty"`
	Key              string `json:"key,omitempty"`
	TSAURL           string `json:"tsa_url,omitempty"`
	// Appearances lists the named visible signatures this profile may use;
	// empty means all of them.
	Appearances       []string `json:"appearances,omitempty"`
	DefaultAppearance string   `json:"default_appearance,omitempty"`
}

// AppearancePreset is a named visible signature style, e.g. with a logo.
type AppearancePreset struct {
	Image string `json:"image,omitempty"`
}
type Config struct {
	SchemaVersion int                         `json:"schema_version"`
	Default       string                      `json:"default"`
	Profiles      map[string]Profile          `json:"profiles"`
	Appearances   map[string]AppearancePreset `json:"appearances,omitempty"`
}
type Credentials struct {
	User     string `json:"username"`
	Password string `json:"password"`
	OTPURI   string `json:"otp_uri,omitempty"`
	Domain   string `json:"-"`
}

func configPath(path string) (string, error) {
	if path != "" {
		return path, nil
	}
	// ~/.config (or XDG_CONFIG_HOME) on every system but Windows, where the
	// user configuration directory is the convention.
	d := os.Getenv("XDG_CONFIG_HOME")
	if d == "" && runtime.GOOS != "windows" {
		home, e := os.UserHomeDir()
		if e != nil {
			return "", e
		}
		d = filepath.Join(home, ".config")
	}
	if d == "" {
		var e error
		if d, e = os.UserConfigDir(); e != nil {
			return "", e
		}
	}
	return filepath.Join(d, "aruba-sign", "profiles.json"), nil
}
func loadConfig(path string) (Config, error) {
	var c Config
	b, e := os.ReadFile(path)
	if os.IsNotExist(e) {
		return Config{SchemaVersion: 1, Profiles: map[string]Profile{}}, nil
	}
	if e != nil {
		return c, fail(2, "config", "configurazione non leggibile")
	}
	if strictJSON(b, &c) != nil || c.SchemaVersion != 1 {
		return c, fail(2, "config", "configurazione non valida o versione non supportata")
	}
	if c.Profiles == nil {
		c.Profiles = map[string]Profile{}
	}
	return c, nil
}
func strictJSON(b []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(target); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return fail(2, "json", "dati JSON finali inattesi")
	}
	return nil
}
func saveConfig(path string, c Config) error {
	// Write through a symlinked configuration instead of replacing the link.
	if fi, e := os.Lstat(path); e == nil && fi.Mode()&os.ModeSymlink != 0 {
		resolved, e := filepath.EvalSymlinks(path)
		if e != nil {
			return fail(2, "config", "collegamento della configurazione non valido")
		}
		path = resolved
	}
	b, e := json.MarshalIndent(c, "", "  ")
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return fail(2, "config", "directory configurazione non scrivibile")
	}
	tmp, e := os.CreateTemp(filepath.Dir(path), ".profiles-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	if _, e = tmp.Write(append(b, '\n')); e == nil {
		e = tmp.Sync()
	}
	tmp.Close()
	if e != nil {
		return e
	}
	return os.Rename(tmp.Name(), path)
}
func capture(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "op", args...)
	out, e := cmd.Output()
	if e != nil {
		return "", fail(3, "vault", "1Password non accessibile: controllare lo sblocco e l’integrazione CLI")
	}
	if len(out) > 1_000_000 {
		return "", fail(3, "vault", "risposta del vault troppo grande")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(out), "\n"), "\r"), nil
}
func (p Profile) readField(ctx context.Context, field string) (string, error) {
	if strings.ContainsAny(field, "/\r\n") {
		return "", fail(2, "config", "riferimento campo non valido")
	}
	ref := "op://" + p.Vault + "/" + p.Item + "/" + field
	return capture(ctx, "read", "--account", p.Account, ref)
}
func (p Profile) Load(ctx context.Context) (Credentials, error) {
	c := Credentials{Domain: p.Domain}
	if c.Domain == "" {
		c.Domain = "firma"
	}
	switch p.Store {
	case "none":
		if p.TSAURL != "" {
			return c, nil
		}
		return c, fail(2, "credentials", "profilo server senza segreti: le credenziali arrivano solo da --credentials-fd")
	case "1password":
		if p.Account == "" || p.Vault == "" || p.Item == "" {
			return c, fail(2, "config", "mancano account, vault o item 1Password")
		}
		u, pw := p.UsernameField, p.PasswordField
		if u == "" {
			u = "username"
		}
		if pw == "" {
			pw = "password"
		}
		var e error
		c.User, e = p.readField(ctx, u)
		if e != nil {
			return c, e
		}
		c.Password, e = p.readField(ctx, pw)
		if e != nil {
			return c, e
		}
	case "keychain":
		b, e := keyring.Get("aruba-sign", p.Key)
		if e != nil {
			return c, fail(3, "vault", "vault del sistema non accessibile")
		}
		if json.Unmarshal([]byte(b), &c) != nil {
			return c, fail(3, "vault", "credenziali nel vault non valide")
		}
		c.Domain = p.Domain
		if c.Domain == "" {
			c.Domain = "firma"
		}
	case "env":
		if p.UsernameEnv == "" || p.PasswordEnv == "" {
			return c, fail(2, "config", "mancano username_env o password_env nel profilo env")
		}
		c.User = strings.TrimSpace(os.Getenv(p.UsernameEnv))
		c.Password = strings.TrimSpace(os.Getenv(p.PasswordEnv))
		if p.OTPUriEnv != "" {
			c.OTPURI = strings.TrimSpace(os.Getenv(p.OTPUriEnv))
		}
		if c.User == "" || c.Password == "" {
			return c, fail(3, "vault", "variabili d'ambiente credenziali mancanti ("+p.UsernameEnv+", "+p.PasswordEnv+")")
		}
	default:
		return c, fail(2, "config", "provider credenziali non supportato")
	}
	if c.User == "" || c.Password == "" {
		return c, fail(3, "vault", "username o password mancanti")
	}
	return c, nil
}

// Code returns a TOTP code from the profile generator. Aruba refuses a code
// already used (return code 0004), also by an earlier command: lastUsed is when
// the previous code was generated, and a code from that same window is never
// returned. notify is called once if Code waits for the next window.
func (p Profile) Code(ctx context.Context, c Credentials, previous string, lastUsed time.Time, notify func(time.Duration)) (string, error) {
	if p.OTPKey != "" {
		uri, e := keyring.Get("aruba-sign", p.OTPKey)
		if e != nil {
			return "", fail(3, "vault", "seed OTP non accessibile nel vault")
		}
		c.OTPURI = uri
	}
	for attempt := 0; attempt < 310; attempt++ {
		period := p.OTPPeriod
		if period == 0 {
			period = 30
		}
		if c.OTPURI != "" {
			if u, e := url.Parse(c.OTPURI); e == nil && u.Query().Get("period") != "" {
				n, _ := strconv.ParseUint(u.Query().Get("period"), 10, 32)
				period = uint(n)
			}
		}
		if period < 1 || period > 300 {
			return "", fail(2, "otp", "periodo TOTP non valido")
		}
		if !lastUsed.IsZero() && time.Now().Unix()/int64(period) <= lastUsed.Unix()/int64(period) {
			if notify != nil {
				notify(time.Unix((lastUsed.Unix()/int64(period)+1)*int64(period), 0).Sub(time.Now()).Round(time.Second))
				notify = nil
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Second):
				continue
			}
		}
		if period >= 10 && int64(period)-time.Now().Unix()%int64(period) < 5 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Second):
				continue
			}
		}
		var code string
		var e error
		if c.OTPURI != "" {
			code, e = generateOTP(c.OTPURI, time.Now())
		} else if p.Store == "1password" {
			if p.OTPField != "" {
				code, e = p.readField(ctx, p.OTPField+"?attribute=otp")
			} else {
				code, e = capture(ctx, "item", "get", p.Item, "--account", p.Account, "--vault", p.Vault, "--otp")
			}
		} else {
			return "", fail(3, "otp", "nessun generatore OTP configurato")
		}
		if e != nil {
			return "", e
		}
		if (len(code) != 6 && len(code) != 8) || strings.Trim(code, "0123456789") != "" {
			return "", fail(3, "otp", "generatore OTP non valido")
		}
		if code != previous {
			return code, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return "", fail(3, "otp", "il generatore OTP non cambia")
}

// otpUsedPath records when the last OTP of a profile was generated: only the
// time, never the code. It lives next to the configuration, like the lock.
func otpUsedPath(config, name string) (string, error) {
	path, e := configPath(config)
	if e != nil {
		return "", e
	}
	if resolved, e := filepath.EvalSymlinks(path); e == nil {
		path = resolved
	}
	return path + "." + fingerprint([]byte(name))[:12] + ".otp-used", nil
}

// otpUsedPathInDir stores the OTP window timestamp inside an explicit state
// directory (for headless containers where the config file is read-only or absent).
func otpUsedPathInDir(dir, name string) (string, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return "", fail(2, "state_dir", "directory stato non scrivibile: "+dir)
	}
	return filepath.Join(dir, "aruba-sign."+fingerprint([]byte(name))[:12]+".otp-used"), nil
}

// validEnvVarName enforces that flags expecting an environment variable name
// receive an identifier (e.g. ARUBA_USERNAME), never an inline secret value.
func validEnvVarName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if i == 0 {
			if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_') {
				return false
			}
		} else {
			if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_') {
				return false
			}
		}
	}
	return true
}
func lastOTPUse(path string) time.Time {
	b, e := os.ReadFile(path)
	if e != nil {
		return time.Time{}
	}
	n, e := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if e != nil {
		return time.Time{}
	}
	return time.Unix(n, 0)
}
func recordOTPUse(path string, at time.Time) error {
	if e := os.WriteFile(path, []byte(strconv.FormatInt(at.Unix(), 10)+"\n"), 0o600); e != nil {
		return fail(2, "otp_state", "impossibile registrare l'uso dell'OTP: firma non inviata")
	}
	return nil
}
func generateOTP(uri string, at time.Time) (string, error) {
	u, e := url.Parse(uri)
	if e != nil || u.Scheme != "otpauth" || u.Host != "totp" {
		return "", fail(2, "otp", "serve un URI otpauth://totp completo")
	}
	key, e := otp.NewKeyFromURL(uri)
	if e != nil {
		return "", fail(2, "otp", "configurazione TOTP non valida")
	}
	q := u.Query()
	digits := 6
	if q.Get("digits") != "" {
		digits, e = strconv.Atoi(q.Get("digits"))
		if e != nil {
			return "", fail(2, "otp", "cifre TOTP non valide")
		}
	}
	if digits != 6 && digits != 8 {
		return "", fail(2, "otp", "TOTP supporta 6 o 8 cifre")
	}
	period := uint64(30)
	if q.Get("period") != "" {
		period, e = strconv.ParseUint(q.Get("period"), 10, 32)
		if e != nil || period == 0 || period > 300 {
			return "", fail(2, "otp", "periodo TOTP non valido")
		}
	}
	alg := otp.AlgorithmSHA1
	switch strings.ToUpper(q.Get("algorithm")) {
	case "", "SHA1":
	case "SHA256":
		alg = otp.AlgorithmSHA256
	case "SHA512":
		alg = otp.AlgorithmSHA512
	default:
		return "", fail(2, "otp", "algoritmo TOTP non supportato")
	}
	code, e := totp.GenerateCodeCustom(key.Secret(), at, totp.ValidateOpts{Period: uint(period), Digits: otp.Digits(digits), Algorithm: alg})
	if e != nil {
		return "", fail(2, "otp", "seed TOTP non valido")
	}
	return code, nil
}

// credentialsFromFD reads username and password for one invocation. The OTP
// seed is refused: it must never reach the server that passes the descriptor.
func credentialsFromFD(fd int, domain string) (Credentials, error) {
	var c Credentials
	b, e := readFD(fd)
	if e != nil {
		return c, e
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return c, fail(2, "credentials", "credenziali JSON non valide")
	}
	if _, ok := fields["otp_uri"]; ok {
		return c, fail(2, "credentials", "il seed OTP non si passa con le credenziali: usare --otp-fd o --manual-otp")
	}
	if strictJSON(b, &c) != nil || c.User == "" || c.Password == "" {
		return Credentials{}, fail(2, "credentials", "credenziali JSON non valide: servono solo username e password")
	}
	c.Domain = domain
	if c.Domain == "" {
		c.Domain = "firma"
	}
	return c, nil
}
func readFD(fd int) ([]byte, error) {
	if fd < 3 {
		return nil, fail(2, "secret_fd", "usare un file descriptor privato >= 3")
	}
	if e := checkPrivateFD(fd); e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "secret")
	if f == nil {
		return nil, fail(2, "secret_fd", "descriptor non valido")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(b) > 65536 {
		return nil, fail(2, "secret_fd", "input segreto non valido")
	}
	return b, nil
}

// checkTSAURL refuses TSA addresses that would put a secret in the profile
// file: credentials belong in the vault, not in the URL.
func checkTSAURL(raw string) error {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.Fragment != "" {
		return fail(2, "tsa_url", "valore non valido per --tsa-url: serve un indirizzo https://")
	}
	if u.User != nil {
		return &Error{Code: 2, Kind: "tsa_url", Message: "--tsa-url non può contenere utente o password", Hint: "salvare le credenziali TSA nel vault del profilo"}
	}
	return nil
}

// redactURL hides the userinfo and the whole query of an address shown to the user.
func redactURL(raw string) string {
	u, e := url.Parse(raw)
	if e != nil {
		if raw == "" {
			return ""
		}
		return "[nascosto]"
	}
	if u.User != nil {
		u.User = url.User("[nascosto]")
	}
	if u.RawQuery != "" || u.ForceQuery {
		// The whole query: a bare token parses as a key, not a value.
		u.RawQuery, u.ForceQuery = "[nascosto]", false
	}
	return u.String()
}
