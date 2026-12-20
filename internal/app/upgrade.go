package app

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	releaseRepo = "zupolgec/aruba-sign"
	// The workflow that builds and attests releases: an archive attested by
	// anything else is refused.
	releaseWorkflow = releaseRepo + "/.github/workflows/release.yml"
	// releaseBundle is the release asset holding the provenance attestation of
	// every archive and of checksums.txt.
	releaseBundle = "attestations.intoto.jsonl"
)

// releaseBase is where releases are looked up. ARUBA_SIGN_DOWNLOAD_BASE points
// tests at a fake release server; it never skips the checksum or the
// attestation check.
func releaseBase() string {
	if b := os.Getenv("ARUBA_SIGN_DOWNLOAD_BASE"); b != "" {
		return strings.TrimSuffix(b, "/")
	}
	return "https://github.com/" + releaseRepo
}

// releaseClient refuses plain http except to the loopback address of a test
// release server, and never follows redirects on its own.
func releaseClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		return checkReleaseURL(r.URL)
	}}
}

func checkReleaseURL(u *url.URL) error {
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1") {
		return nil
	}
	return errors.New("release URL must be https")
}

// latestRelease reads the tag from the redirect of releases/latest, which has
// no API rate limit. The repository publishes only CLI releases.
func latestRelease(ctx context.Context) (string, error) {
	req, e := http.NewRequestWithContext(ctx, "HEAD", releaseBase()+"/releases/latest", nil)
	if e != nil {
		return "", e
	}
	if e := checkReleaseURL(req.URL); e != nil {
		return "", e
	}
	client := releaseClient(10 * time.Second)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := client.Do(req)
	if e != nil {
		return "", e
	}
	resp.Body.Close()
	location := resp.Header.Get("Location")
	i := strings.Index(location, "/releases/tag/")
	if resp.StatusCode/100 != 3 || i < 0 {
		return "", fmt.Errorf("no release found (HTTP %d)", resp.StatusCode)
	}
	tag, e := url.PathUnescape(location[i+len("/releases/tag/"):])
	if e != nil || parseSemver(strings.TrimPrefix(tag, "v")) == nil {
		return "", fmt.Errorf("unexpected release tag %q", tag)
	}
	return tag, nil
}

// parseSemver reads X.Y.Z and refuses prereleases and builds from source
// (0.2.0-3-gabc1234, +dirty): only those are releases.
func parseSemver(v string) []int {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, e := strconv.Atoi(p)
		if e != nil || n < 0 || strconv.Itoa(n) != p {
			return nil
		}
		out[i] = n
	}
	return out
}

func newerVersion(latest, current string) bool {
	l, c := parseSemver(latest), parseSemver(current)
	if l == nil || c == nil {
		return false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func assetName() string {
	name := "aruba-sign_" + runtime.GOOS + "_" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		return name + ".zip"
	}
	return name + ".tar.gz"
}

func assetExists(ctx context.Context, tag, name string) error {
	req, e := http.NewRequestWithContext(ctx, "HEAD", releaseBase()+"/releases/download/"+tag+"/"+name, nil)
	if e != nil {
		return e
	}
	if e := checkReleaseURL(req.URL); e != nil {
		return e
	}
	resp, e := releaseClient(20 * time.Second).Do(req)
	if e != nil {
		return e
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errReleaseMissing
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// errReleaseMissing is a release or asset that does not exist, as opposed to
// a server that could not be reached or answered with an error.
var errReleaseMissing = errors.New("release not found")

func download(ctx context.Context, tag, name string, limit int64) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", releaseBase()+"/releases/download/"+tag+"/"+name, nil)
	if e != nil {
		return nil, e
	}
	if e := checkReleaseURL(req.URL); e != nil {
		return nil, e
	}
	resp, e := releaseClient(5 * time.Minute).Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", name, resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s too large", name)
	}
	return b, nil
}

// checksumFor finds the archive in checksums.txt ("<sha256>  <name>").
func checksumFor(sums []byte, name string) string {
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

// verifyAttestation checks that the archive was built and attested by the
// release workflow of this repository, at that tag. The bundle comes with the
// release, so gh needs no login.
func verifyAttestation(ctx context.Context, archive, bundle, tag string) error {
	gh, e := exec.LookPath("gh")
	if e != nil {
		return &Error{Code: 1, Kind: "verifier_missing", Message: "GitHub CLI (gh) non trovata: serve per verificare la provenienza della release", Hint: "installarla da https://cli.github.com (non serve fare login) e ripetere"}
	}
	cmd := exec.CommandContext(ctx, gh, "attestation", "verify", archive, "--bundle", bundle, "--repo", releaseRepo, "--signer-workflow", releaseWorkflow, "--source-ref", "refs/tags/"+tag, "--deny-self-hosted-runners")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if cmd.Run() != nil {
		return &Error{Code: 1, Kind: "attestation", Message: "provenienza della release non verificata: nessun aggiornamento installato", Hint: "riprovare più tardi; se l'errore resta, segnalarlo su https://github.com/" + releaseRepo + "/issues"}
	}
	return nil
}

// extractBinary takes only aruba-sign_<os>_<arch>/aruba-sign[.exe] from the
// archive, refusing other paths and a binary larger than limit.
func extractBinary(archive []byte, limit int64) ([]byte, error) {
	dir := strings.TrimSuffix(strings.TrimSuffix(assetName(), ".zip"), ".tar.gz")
	want := dir + "/aruba-sign"
	if runtime.GOOS == "windows" {
		want += ".exe"
	}
	read := func(r io.Reader) ([]byte, error) {
		b, e := io.ReadAll(io.LimitReader(r, limit+1))
		if e == nil && int64(len(b)) > limit {
			e = errors.New("binary too large")
		}
		return b, e
	}
	if runtime.GOOS == "windows" {
		z, e := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if e != nil {
			return nil, e
		}
		for _, f := range z.File {
			if f.Name == want {
				r, e := f.Open()
				if e != nil {
					return nil, e
				}
				defer r.Close()
				return read(r)
			}
		}
		return nil, errors.New("binary not in archive")
	}
	gz, e := gzip.NewReader(bytes.NewReader(archive))
	if e != nil {
		return nil, e
	}
	tr := tar.NewReader(gz)
	for {
		h, e := tr.Next()
		if e != nil {
			return nil, errors.New("binary not in archive")
		}
		if h.Name == want && h.Typeflag == tar.TypeReg {
			return read(tr)
		}
	}
}

// sourceBuild tells a release binary from one built from a checkout.
func sourceBuild() bool { return Channel != "release" || parseSemver(Version) == nil }

// writeFileAtomic writes through an exclusive temp file in the same folder and
// renames it over path, so a symlink or a planted name is never followed.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, e := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(data)
	if e == nil {
		e = tmp.Chmod(perm)
	}
	if ce := tmp.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(tmp.Name(), path)
}

// readSmallRegular reads a state file only if it is a regular file of at most
// limit bytes: a FIFO or a device would block the command.
func readSmallRegular(path string, limit int64) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("not a small regular file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// packageManaged names the package manager that owns the binary, if any.
func packageManaged(exe string) string {
	for _, p := range []string{"/Cellar/", "/homebrew/", "/linuxbrew/"} {
		if strings.Contains(exe, p) {
			return "brew upgrade aruba-sign"
		}
	}
	return ""
}

type upgradeResult struct {
	SchemaVersion   int    `json:"schema_version"`
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	UpdateAvailable bool   `json:"update_available"`
	Installed       string `json:"installed,omitempty"`
	Path            string `json:"path,omitempty"`
	// SkillUpdate is "failed" when the binary was upgraded but the installed
	// skills were not: run aruba-sign skill update.
	SkillUpdate string `json:"skill_update,omitempty"`
}

func (c *CLI) upgradeCommand() *cobra.Command {
	var check bool
	cmd := &cobra.Command{Use: "upgrade [X.Y.Z]", Aliases: []string{"update", "self-update"}, Args: cobra.MaximumNArgs(1),
		Short: "Aggiorna aruba-sign all'ultima versione, verificandone la provenienza",
		Long:  "Scarica la release per questo sistema, controlla SHA-256 e attestazione di\nprovenienza (con GitHub CLI, senza login) e sostituisce il binario in modo\natomico. Se un controllo fallisce l'installazione attuale resta com'è.",
		Example: `  aruba-sign upgrade --check
  aruba-sign upgrade
  aruba-sign upgrade 0.3.0`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			exe, e := os.Executable()
			if e == nil {
				exe, e = filepath.EvalSymlinks(exe)
			}
			if e != nil {
				return fail(1, "executable", "percorso del binario non trovato")
			}
			if !check {
				if sourceBuild() {
					return &Error{Code: 2, Kind: "source_build", Message: "questo binario è compilato dai sorgenti (versione " + Version + ")", Hint: "aggiornarlo dal repository: git pull && make install"}
				}
				if m := packageManaged(exe); m != "" {
					return &Error{Code: 2, Kind: "package_manager", Message: "aruba-sign è installato da un gestore di pacchetti", Hint: m}
				}
			}
			r := upgradeResult{SchemaVersion: 1, Current: Version}
			tag := ""
			if len(args) == 1 {
				if parseSemver(strings.TrimPrefix(args[0], "v")) == nil {
					return &Error{Code: 2, Kind: "usage", Message: "versione non valida: usare X.Y.Z"}
				}
				tag = "v" + strings.TrimPrefix(args[0], "v")
				if e := assetExists(ctx, tag, assetName()); errors.Is(e, errReleaseMissing) {
					return &Error{Code: 2, Kind: "release_missing", Message: "release " + tag + " non trovata per " + runtime.GOOS + "/" + runtime.GOARCH, Hint: "versioni disponibili: https://github.com/" + releaseRepo + "/releases"}
				} else if e != nil {
					return &Error{Code: 4, Kind: "release_check", Message: "release " + tag + " non controllata: " + e.Error(), Hint: "controllare la connessione o https://github.com/" + releaseRepo + "/releases"}
				}
			} else if tag, e = latestRelease(ctx); e != nil {
				return &Error{Code: 4, Kind: "release_check", Message: "ultima versione non trovata: " + e.Error(), Hint: "controllare la connessione o https://github.com/" + releaseRepo + "/releases"}
			}
			r.Latest = strings.TrimPrefix(tag, "v")
			r.UpdateAvailable = newerVersion(r.Latest, Version)
			if check {
				if c.JSON {
					return c.emit(r)
				}
				if r.UpdateAvailable {
					return c.say("disponibile aruba-sign " + r.Latest + " (installata " + Version + "): aruba-sign upgrade")
				}
				return c.say("aruba-sign " + Version + " è l'ultima versione")
			}
			if len(args) == 0 && !r.UpdateAvailable {
				if c.JSON {
					return c.emit(r)
				}
				return c.say("aruba-sign " + Version + " è già l'ultima versione")
			}
			if e := installRelease(ctx, tag, exe); e != nil {
				return e
			}
			r.Installed, r.Path = r.Latest, exe
			// The new binary carries its own skill: refresh the copies the CLI
			// installed and nobody edited.
			skillsFailed := exec.CommandContext(ctx, exe, "skill", "update", "--json").Run() != nil
			if skillsFailed {
				r.SkillUpdate = "failed"
			}
			if c.JSON {
				return c.emit(r)
			}
			if skillsFailed {
				fmt.Fprintln(c.Err, paint(c.printErrColor, ansiYellow, "warning:")+" binario aggiornato, ma le skill installate no: aruba-sign skill update")
			}
			return c.say("aruba-sign aggiornato a " + r.Latest + " (" + exe + ")")
		}}
	cmd.Flags().BoolVar(&check, "check", false, "controlla soltanto se c'è una versione nuova")
	return cmd
}

// installRelease downloads, verifies and swaps in the release binary. On any
// failure the installed binary stays untouched.
func installRelease(ctx context.Context, tag, exe string) error {
	name := assetName()
	archive, e := download(ctx, tag, name, 200<<20)
	if e != nil {
		return &Error{Code: 4, Kind: "download", Message: "release " + tag + " non scaricata per " + runtime.GOOS + "/" + runtime.GOARCH + ": " + e.Error()}
	}
	sums, e := download(ctx, tag, "checksums.txt", 1<<20)
	if e != nil {
		return &Error{Code: 4, Kind: "download", Message: "checksums.txt della release " + tag + " non scaricato"}
	}
	if want := checksumFor(sums, name); want == "" || want != sha256Hex(archive) {
		return &Error{Code: 1, Kind: "checksum", Message: "SHA-256 dell'archivio non corrispondente: nessun aggiornamento installato"}
	}
	bundle, e := download(ctx, tag, releaseBundle, 10<<20)
	if e != nil {
		return &Error{Code: 1, Kind: "attestation", Message: "attestazione di provenienza assente nella release " + tag + ": nessun aggiornamento installato"}
	}
	work, e := os.MkdirTemp("", "aruba-sign-upgrade-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(work)
	archivePath, bundlePath := filepath.Join(work, name), filepath.Join(work, releaseBundle)
	if e := os.WriteFile(archivePath, archive, 0600); e != nil {
		return e
	}
	if e := os.WriteFile(bundlePath, bundle, 0600); e != nil {
		return e
	}
	if e := verifyAttestation(ctx, archivePath, bundlePath, tag); e != nil {
		return e
	}
	binary, e := extractBinary(archive, 200<<20)
	if e != nil {
		return &Error{Code: 1, Kind: "archive", Message: "archivio della release non valido: " + e.Error()}
	}
	dir := filepath.Dir(exe)
	// One upgrade at a time in this folder.
	lockPath := filepath.Join(dir, ".aruba-sign-upgrade.lock")
	lock, e := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		if os.IsExist(e) {
			return &Error{Code: 1, Kind: "upgrade_running", Message: "un altro aggiornamento è in corso in " + dir, Hint: "se non è vero, eliminare " + lockPath}
		}
		return &Error{Code: 1, Kind: "permission", Message: "cartella del binario non scrivibile: " + dir, Hint: "reinstallare con lo script di installazione, o aggiornare con il gestore di pacchetti usato"}
	}
	lock.Close()
	defer os.Remove(lockPath)
	pattern := ".aruba-sign-new-*"
	if runtime.GOOS == "windows" {
		pattern += ".exe"
	}
	tmp, e := os.CreateTemp(dir, pattern)
	if e != nil {
		return &Error{Code: 1, Kind: "permission", Message: "cartella del binario non scrivibile: " + dir, Hint: "reinstallare con lo script di installazione, o aggiornare con il gestore di pacchetti usato"}
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_, e = tmp.Write(binary)
	if e == nil {
		e = tmp.Chmod(0755)
	}
	if e == nil {
		e = tmp.Sync()
	}
	if ce := tmp.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return fail(1, "write", "nuovo binario non scritto")
	}
	out, e := exec.CommandContext(ctx, tmpPath, "version", "--json").Output()
	var v struct{ Version string }
	if e != nil || json.Unmarshal(out, &v) != nil || v.Version != strings.TrimPrefix(tag, "v") {
		return fail(1, "smoke_test", "il nuovo binario non risponde con la versione attesa: nessun aggiornamento installato")
	}
	if e := swapBinary(tmpPath, exe); e != nil {
		var lost *backupError
		if errors.As(e, &lost) {
			return &Error{Code: 1, Kind: "rollback", Message: "binario non sostituito e non ripristinato", Hint: "la versione precedente è in " + lost.backup + ": rinominarla in " + exe}
		}
		return &Error{Code: 1, Kind: "permission", Message: "binario non sostituito: " + e.Error(), Hint: "reinstallare con lo script di installazione"}
	}
	return nil
}

// backupError reports a Windows swap whose rollback failed too: the previous
// binary is kept at backup.
type backupError struct{ backup string }

func (e *backupError) Error() string { return "rollback failed, previous binary at " + e.backup }

// swapBinary renames the new binary over the running one. Windows cannot
// replace a running exe: it is moved aside first and put back on failure.
func swapBinary(newPath, exe string) error {
	if runtime.GOOS != "windows" {
		return os.Rename(newPath, exe)
	}
	// A name for this upgrade only: a concurrent run never touches it.
	f, e := os.CreateTemp(filepath.Dir(exe), ".aruba-sign-old-*.exe")
	if e != nil {
		return e
	}
	old := f.Name()
	f.Close()
	os.Remove(old)
	if e := os.Rename(exe, old); e != nil {
		return e
	}
	if e := os.Rename(newPath, exe); e != nil {
		if os.Rename(old, exe) != nil {
			// The only copy of the previous binary: mark it so no cleanup
			// deletes it.
			os.WriteFile(old+keepSuffix, nil, 0600)
			return &backupError{backup: old}
		}
		return e
	}
	return nil
}

// keepSuffix marks a backup left by a failed rollback, which removeOldBinary
// never deletes. install.ps1 writes the same marker.
const keepSuffix = ".keep"

// removeOldBinary deletes what earlier Windows upgrades left behind, once the
// installed binary runs: never from a candidate being checked, and never
// while an upgrade holds the lock.
func removeOldBinary() {
	if runtime.GOOS != "windows" {
		return
	}
	exe, e := os.Executable()
	if e != nil || strings.HasPrefix(filepath.Base(exe), ".aruba-sign-") {
		return
	}
	dir := filepath.Dir(exe)
	if _, e := os.Stat(filepath.Join(dir, ".aruba-sign-upgrade.lock")); e == nil {
		return
	}
	old, _ := filepath.Glob(filepath.Join(dir, ".aruba-sign-old-*.exe"))
	for _, f := range old {
		if _, e := os.Stat(f + keepSuffix); e == nil {
			continue
		}
		os.Remove(f)
	}
}

// updateCheck is the cached result of the background release check.
type updateCheck struct {
	CheckedAt  time.Time `json:"checked_at"`
	NextCheck  time.Time `json:"next_check"`
	Latest     string    `json:"latest"`
	Failures   int       `json:"failures"`
	NotifiedAt time.Time `json:"notified_at"`
}

// noUpdateCheck lists the commands that never start the background check.
var noUpdateCheck = map[string]bool{"aruba-sign": true, "help": true, "completion": true, "version": true, "upgrade": true, "skill": true, "__complete": true, "__completeNoDesc": true}

// updateNotice prints at most once a day, on stderr, a newer version found by
// an earlier check, and starts a new check in the background when the last is
// older than a day. The check never delays the command: it is abandoned when
// the command ends. Off for --json, CI, ARUBA_SIGN_NO_UPDATE_CHECK, builds
// from source and when stderr is not a terminal.
func (c *CLI) updateNotice(cmd *cobra.Command, now time.Time) {
	if c.JSON || !isTerminal(c.Err) || os.Getenv("CI") != "" || os.Getenv("ARUBA_SIGN_NO_UPDATE_CHECK") != "" || sourceBuild() {
		return
	}
	// --offline promises no network: no check either.
	if f := cmd.Flags().Lookup("offline"); f != nil && f.Value.String() == "true" {
		return
	}
	dir, e := stateDir()
	if e != nil {
		return
	}
	path := filepath.Join(dir, "update-check.json")
	var s updateCheck
	if b, e := readSmallRegular(path, 4096); e == nil {
		json.Unmarshal(b, &s)
	}
	save := func() {
		if os.MkdirAll(dir, 0700) != nil {
			return
		}
		b, _ := json.Marshal(s)
		writeFileAtomic(path, b, 0600)
	}
	if newerVersion(s.Latest, Version) && now.Sub(s.NotifiedAt) > 24*time.Hour {
		fmt.Fprintln(c.Err, paint(c.printErrColor, ansiDim, "hint:")+" disponibile aruba-sign "+s.Latest+" (installata "+Version+"): aruba-sign upgrade")
		s.NotifiedAt = now
		save()
	}
	root := cmd
	for root.HasParent() && root.Parent().HasParent() {
		root = root.Parent()
	}
	if noUpdateCheck[root.Name()] || now.Before(s.NextCheck) {
		return
	}
	// Record the next attempt before starting, with a backoff after failures,
	// so a slow or failing check is not repeated on every command.
	backoff := 24 * time.Hour
	if s.Failures > 0 {
		backoff = time.Duration(min(s.Failures, 7)) * 24 * time.Hour
	}
	s.NextCheck = now.Add(backoff)
	save()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		tag, e := latestRelease(ctx)
		if e != nil {
			s.Failures++
			s.NextCheck = now.Add(time.Duration(min(s.Failures, 7)) * 24 * time.Hour)
		} else {
			s.Failures, s.Latest, s.CheckedAt = 0, strings.TrimPrefix(tag, "v"), now
		}
		save()
	}()
}
