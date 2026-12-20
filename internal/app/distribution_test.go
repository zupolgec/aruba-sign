//go:build darwin || linux

package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// fakeRelease serves a release the way GitHub does: releases/latest
// redirects to the tag, assets are under releases/download/<tag>/.
type fakeRelease struct {
	server *httptest.Server
	tag    string
	mu     sync.Mutex
	assets map[string][]byte
}

func (r *fakeRelease) asset(name string) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.assets[name]
}

func (r *fakeRelease) setAsset(name string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.assets[name] = b
}

func buildVersion(t *testing.T, version, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", out, "-ldflags", "-X aruba-sign/internal/app.Version="+version+" -X aruba-sign/internal/app.Channel=release", "../../cmd/aruba-sign")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(string(b))
	}
}

func newFakeRelease(t *testing.T, version string) *fakeRelease {
	t.Helper()
	dir := t.TempDir()
	name := "aruba-sign_" + runtime.GOOS + "_" + runtime.GOARCH
	binary := filepath.Join(dir, "aruba-sign")
	buildVersion(t, version, binary)
	data, _ := os.ReadFile(binary)
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0755})
	tw.WriteHeader(&tar.Header{Name: name + "/aruba-sign", Typeflag: tar.TypeReg, Mode: 0755, Size: int64(len(data))})
	tw.Write(data)
	tw.Close()
	gz.Close()
	r := &fakeRelease{tag: "v" + version, assets: map[string][]byte{
		name + ".tar.gz":            archive.Bytes(),
		"checksums.txt":             []byte(sha256Hex(archive.Bytes()) + "  " + name + ".tar.gz\n"),
		"attestations.intoto.jsonl": []byte(`{"synthetic":"bundle"}` + "\n"),
	}}
	r.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/releases/latest" {
			http.Redirect(w, req, r.server.URL+"/releases/tag/"+r.tag, http.StatusFound)
			return
		}
		prefix := "/releases/download/" + r.tag + "/"
		if b := r.asset(strings.TrimPrefix(req.URL.Path, prefix)); b != nil && strings.HasPrefix(req.URL.Path, prefix) {
			w.Write(b)
			return
		}
		http.NotFound(w, req)
	}))
	t.Cleanup(r.server.Close)
	return r
}

// fakeGH stands in for GitHub CLI: it records the verify arguments and
// succeeds, or fails with GH_FAIL set. It is found through PATH, like the
// real one; no hook disables the check.
func fakeGH(t *testing.T) (dir, argsFile string) {
	t.Helper()
	dir = t.TempDir()
	argsFile = filepath.Join(dir, "args")
	script := "#!/bin/sh\necho \"$@\" > " + argsFile + "\n[ -z \"${GH_FAIL:-}\" ]\n"
	os.WriteFile(filepath.Join(dir, "gh"), []byte(script), 0755)
	return dir, argsFile
}

func distributionEnv(r *fakeRelease, path string, extra ...string) []string {
	env := []string{"PATH=" + path, "HOME=" + os.TempDir(), "ARUBA_SIGN_DOWNLOAD_BASE=" + r.server.URL}
	return append(env, extra...)
}

func TestInstallScript(t *testing.T) {
	r := newFakeRelease(t, "9.9.9")
	gh, argsFile := fakeGH(t)
	system := "/usr/bin:/bin:/usr/sbin:/sbin"
	install := func(env ...string) (string, string, error) {
		dest := t.TempDir()
		cmd := exec.Command("sh", "../../install.sh")
		cmd.Env = append(distributionEnv(r, gh+":"+system, "ARUBA_SIGN_INSTALL_DIR="+dest), env...)
		out, e := cmd.CombinedOutput()
		return dest, string(out), e
	}
	installed := func(dest string) string {
		out, _ := exec.Command(filepath.Join(dest, "aruba-sign"), "version", "--json").Output()
		var v struct{ Version string }
		json.Unmarshal(out, &v)
		return v.Version
	}

	dest, out, e := install()
	if e != nil || installed(dest) != "9.9.9" {
		t.Fatalf("latest: %v %s", e, out)
	}
	args, _ := os.ReadFile(argsFile)
	for _, want := range []string{"attestation verify", "--repo zupolgec/aruba-sign", "--signer-workflow zupolgec/aruba-sign/.github/workflows/release.yml", "--source-ref refs/tags/v9.9.9", "--bundle"} {
		if !strings.Contains(string(args), want) {
			t.Fatalf("gh called without %q: %s", want, args)
		}
	}
	if dest, out, e = install("ARUBA_SIGN_VERSION=9.9.9"); e != nil || installed(dest) != "9.9.9" {
		t.Fatalf("pinned: %v %s", e, out)
	}
	for name, env := range map[string][]string{
		"missing version":    {"ARUBA_SIGN_VERSION=1.2.3"},
		"failed attestation": {"GH_FAIL=1"},
		"no gh":              {"PATH=" + system},
	} {
		dest, out, e := install(env...)
		if _, statErr := os.Stat(filepath.Join(dest, "aruba-sign")); e == nil || statErr == nil || !strings.Contains(out, "error:") {
			t.Errorf("%s: must fail without leaving a binary: %v %s", name, e, out)
		}
	}
	good := r.asset("checksums.txt")
	r.setAsset("checksums.txt", []byte(strings.Repeat("0", 64)+"  aruba-sign_"+runtime.GOOS+"_"+runtime.GOARCH+".tar.gz\n"))
	dest, out, e = install()
	if _, statErr := os.Stat(filepath.Join(dest, "aruba-sign")); e == nil || statErr == nil || !strings.Contains(out, "SHA-256") {
		t.Errorf("checksum mismatch accepted: %v %s", e, out)
	}
	r.setAsset("checksums.txt", good)

	// Plain http only to this machine: a loopback prefix with another host after
	// the @ is that other host.
	dest, out, e = install("ARUBA_SIGN_DOWNLOAD_BASE=http://127.0.0.1:80@example.invalid")
	if _, statErr := os.Stat(filepath.Join(dest, "aruba-sign")); e == nil || statErr == nil || !strings.Contains(out, "deve essere https") {
		t.Errorf("loopback prefix with another host accepted: %v %s", e, out)
	}
	// A file over its size limit is refused before it is checked or extracted.
	r.setAsset("checksums.txt", bytes.Repeat([]byte("x"), 2<<20))
	dest, out, e = install()
	if _, statErr := os.Stat(filepath.Join(dest, "aruba-sign")); e == nil || statErr == nil || !strings.Contains(out, "troppo grande") {
		t.Errorf("oversized download accepted: %v %s", e, out)
	}
	r.setAsset("checksums.txt", good)
}

// install.ps1 runs only on Windows, but its URL check comes first and runs
// anywhere pwsh does.
func TestInstallPs1DownloadBase(t *testing.T) {
	if _, e := exec.LookPath("pwsh"); e != nil {
		t.Skip("pwsh not installed")
	}
	for base, refused := range map[string]bool{
		"http://127.0.0.1:80@example.invalid": true,
		"http://localhost:1@example.invalid":  true,
		"http://example.invalid":              true,
		"http://127.0.0.1:1":                  false,
		"http://[::1]:1":                      false,
	} {
		cmd := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-File", "../../install.ps1")
		cmd.Env = append(os.Environ(), "ARUBA_SIGN_DOWNLOAD_BASE="+base, "PATH=/usr/bin:/bin")
		out, _ := cmd.CombinedOutput()
		if got := strings.Contains(string(out), "deve essere https"); got != refused {
			t.Errorf("%s: refused=%v, want %v: %s", base, got, refused, out)
		}
	}
}

func TestUpgrade(t *testing.T) {
	r := newFakeRelease(t, "9.9.9")
	gh, _ := fakeGH(t)
	path := gh + ":/usr/bin:/bin"
	installed := func() (string, string) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "aruba-sign")
		buildVersion(t, "1.0.0", exe)
		return dir, exe
	}
	version := func(exe string) string {
		out, _ := exec.Command(exe, "version", "--json").Output()
		var v struct{ Version string }
		json.Unmarshal(out, &v)
		return v.Version
	}
	run := func(exe string, env []string, args ...string) (int, string, string) {
		cmd := exec.Command(exe, args...)
		cmd.Env = env
		var out, errout bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errout
		cmd.Run()
		return cmd.ProcessState.ExitCode(), out.String(), errout.String()
	}
	state := "XDG_STATE_HOME=" + t.TempDir()

	_, exe := installed()
	code, out, _ := run(exe, distributionEnv(r, path, state), "upgrade", "--check", "--json")
	var check upgradeResult
	if code != 0 || json.Unmarshal([]byte(out), &check) != nil || !check.UpdateAvailable || check.Latest != "9.9.9" || version(exe) != "1.0.0" {
		t.Fatalf("check: %d %s", code, out)
	}
	if code, out, errout := run(exe, distributionEnv(r, path, state), "upgrade", "--json"); code != 0 || version(exe) != "9.9.9" {
		t.Fatalf("upgrade: %d %s %s", code, out, errout)
	}

	for name, env := range map[string][]string{
		"failed attestation": distributionEnv(r, path, state, "GH_FAIL=1"),
		"no gh":              distributionEnv(r, "/usr/bin:/bin", state),
	} {
		dir, exe := installed()
		if code, _, errout := run(exe, env, "upgrade"); code == 0 || version(exe) != "1.0.0" || !strings.Contains(errout, "error:") {
			t.Errorf("%s: %d %s", name, code, errout)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Errorf("%s left files behind: %v", name, entries)
		}
	}
	good := r.asset("checksums.txt")
	r.setAsset("checksums.txt", []byte(strings.Repeat("0", 64)+"  aruba-sign_"+runtime.GOOS+"_"+runtime.GOARCH+".tar.gz\n"))
	_, exe = installed()
	if code, _, errout := run(exe, distributionEnv(r, path, state), "upgrade"); code == 0 || version(exe) != "1.0.0" || !strings.Contains(errout, "SHA-256") {
		t.Errorf("checksum mismatch: %d %s", code, errout)
	}
	r.setAsset("checksums.txt", good)

	// A build from a checkout upgrades with git, not by replacing itself,
	// even on a release tag, where go build reports X.Y.Z too.
	if code, _, errout := run(cliBinary(t), distributionEnv(r, path, state), "--json", "upgrade"); code != 2 || !strings.Contains(errout, "source_build") {
		t.Errorf("source build: %d %s", code, errout)
	}
	tagged := filepath.Join(t.TempDir(), "aruba-sign")
	if b, e := exec.Command("go", "build", "-o", tagged, "-ldflags", "-X aruba-sign/internal/app.Version=1.0.0", "../../cmd/aruba-sign").CombinedOutput(); e != nil {
		t.Fatal(string(b))
	}
	if code, _, errout := run(tagged, distributionEnv(r, path, state), "--json", "upgrade"); code != 2 || !strings.Contains(errout, "source_build") {
		t.Errorf("source build on a tag: %d %s", code, errout)
	}
	// An explicit version is looked up, not assumed.
	_, exe = installed()
	if code, _, errout := run(exe, distributionEnv(r, path, state), "--json", "upgrade", "8.8.8", "--check"); code != 2 || !strings.Contains(errout, "release_missing") {
		t.Errorf("missing explicit version: %d %s", code, errout)
	}
	// A network failure is not a missing release.
	offline := []string{"PATH=" + path, "HOME=" + os.TempDir(), "ARUBA_SIGN_DOWNLOAD_BASE=http://127.0.0.1:1", state}
	if code, _, errout := run(exe, offline, "--json", "upgrade", "8.8.8", "--check"); code != 4 || strings.Contains(errout, "release_missing") {
		t.Errorf("unreachable server: %d %s", code, errout)
	}
	// With --json a failed skill update is reported in the result, not as text.
	broken := t.TempDir()
	os.MkdirAll(filepath.Join(broken, "aruba-sign"), 0700)
	os.WriteFile(filepath.Join(broken, "aruba-sign", "skills.json"), []byte("{not json"), 0600)
	_, exe = installed()
	code, out, errout := run(exe, distributionEnv(r, path, "XDG_STATE_HOME="+broken), "upgrade", "--json")
	if code != 0 || version(exe) != "9.9.9" || errout != "" || !strings.Contains(out, `"skill_update":"failed"`) {
		t.Errorf("skill update failure with --json: %d %q %q", code, out, errout)
	}
}

func TestSkillInstallAndUpdate(t *testing.T) {
	dir := t.TempDir()
	env := []string{"XDG_STATE_HOME=" + t.TempDir()}
	r := runCLI(t, nil, env, "skill", "--print")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "---\nname: aruba-sign") {
		t.Fatalf("print: %+v", r)
	}
	embedded := r.stdout
	if r = runCLI(t, nil, env, "--json", "skill", "--dir", dir); r.code != 0 || !strings.Contains(r.stdout, `"status":"written"`) {
		t.Fatalf("install: %+v", r)
	}
	path := filepath.Join(dir, "aruba-sign", "SKILL.md")
	if b, _ := os.ReadFile(path); string(b) != embedded {
		t.Fatal("installed skill differs from the embedded one")
	}
	// An old copy written by the CLI is refreshed; one edited by hand is kept.
	os.WriteFile(path, []byte("old"), 0644)
	statePath := strings.TrimPrefix(env[0], "XDG_STATE_HOME=") + "/aruba-sign/skills.json"
	b, _ := os.ReadFile(statePath)
	var s skillState
	json.Unmarshal(b, &s)
	for k := range s.Installed {
		s.Installed[k] = sha256Hex([]byte("old"))
	}
	b, _ = json.Marshal(s)
	os.WriteFile(statePath, b, 0600)
	if r = runCLI(t, nil, env, "--json", "skill", "update"); r.code != 0 || !strings.Contains(r.stdout, `"status":"written"`) {
		t.Fatalf("update: %+v", r)
	}
	os.WriteFile(path, []byte("edited by hand"), 0644)
	if r = runCLI(t, nil, env, "--json", "skill", "update"); r.code != 0 || !strings.Contains(r.stdout, `"status":"skipped_modified"`) {
		t.Fatalf("edited copy: %+v", r)
	}
	if b, _ := os.ReadFile(path); string(b) != "edited by hand" {
		t.Fatal("edited copy overwritten")
	}
	if r = runCLI(t, nil, env, "--json", "skill", "--dir", dir); r.code != 0 || !strings.Contains(r.stdout, `"status":"skipped_modified"`) {
		t.Fatalf("install over edited copy: %+v", r)
	}
	if r = runCLI(t, nil, env, "--json", "skill", "--dir", dir, "--force"); r.code != 0 || !strings.Contains(r.stdout, `"status":"written"`) {
		t.Fatalf("force: %+v", r)
	}

	// A SKILL.md that is a symlink, or that cannot be read, is never written.
	outside := filepath.Join(t.TempDir(), "outside.md")
	linked := t.TempDir()
	os.MkdirAll(filepath.Join(linked, "aruba-sign"), 0755)
	os.Symlink(outside, filepath.Join(linked, "aruba-sign", "SKILL.md"))
	if r = runCLI(t, nil, env, "--json", "skill", "--dir", linked, "--force"); r.code != 2 {
		t.Fatalf("symlink: %+v", r)
	}
	if _, e := os.Stat(outside); e == nil {
		t.Fatal("wrote through a symlink")
	}
	if os.Geteuid() != 0 {
		unreadable := t.TempDir()
		p := filepath.Join(unreadable, "aruba-sign", "SKILL.md")
		os.MkdirAll(filepath.Dir(p), 0755)
		os.WriteFile(p, []byte("mine"), 0200)
		if r = runCLI(t, nil, env, "--json", "skill", "--dir", unreadable); r.code != 2 {
			t.Fatalf("unreadable: %+v", r)
		}
		os.Chmod(p, 0600)
		if b, _ := os.ReadFile(p); string(b) != "mine" {
			t.Fatal("unreadable copy overwritten")
		}
	}
	// A skill folder that is a symlink is not followed, on install or update.
	elsewhere := t.TempDir()
	viaLink := t.TempDir()
	os.Symlink(elsewhere, filepath.Join(viaLink, "aruba-sign"))
	if r = runCLI(t, nil, env, "--json", "skill", "--dir", viaLink, "--force"); r.code != 2 {
		t.Fatalf("symlinked folder: %+v", r)
	}
	if _, e := os.Stat(filepath.Join(elsewhere, "SKILL.md")); e == nil {
		t.Fatal("wrote through a symlinked folder")
	}
	moved := t.TempDir()
	if r = runCLI(t, nil, env, "--json", "skill", "--dir", moved); r.code != 0 {
		t.Fatalf("install: %+v", r)
	}
	os.WriteFile(filepath.Join(moved, "aruba-sign", "SKILL.md"), []byte("old"), 0644)
	b, _ = os.ReadFile(statePath)
	json.Unmarshal(b, &s)
	movedPath, _ := filepath.Abs(filepath.Join(moved, "aruba-sign", "SKILL.md"))
	s.Installed[movedPath] = sha256Hex([]byte("old"))
	b, _ = json.Marshal(s)
	os.WriteFile(statePath, b, 0600)
	os.Rename(filepath.Join(moved, "aruba-sign"), filepath.Join(elsewhere, "real"))
	os.WriteFile(filepath.Join(elsewhere, "real", "SKILL.md"), []byte("old"), 0644)
	os.Symlink(filepath.Join(elsewhere, "real"), filepath.Join(moved, "aruba-sign"))
	if r = runCLI(t, nil, env, "--json", "skill", "update"); r.code != 0 || !strings.Contains(r.stdout, `"status":"skipped_unsafe"`) {
		t.Fatalf("update through a symlinked folder: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(elsewhere, "real", "SKILL.md")); string(b) != "old" {
		t.Fatal("update wrote through a symlinked folder")
	}
	// With several targets, one unsafe destination stops the command before any write.
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".claude", "skills"), 0755)
	os.Symlink(elsewhere, filepath.Join(home, ".claude", "skills", "aruba-sign"))
	if r = runCLI(t, nil, append([]string{"HOME=" + home}, env...), "--json", "skill", "--all"); r.code != 2 {
		t.Fatalf("--all with an unsafe target: %+v", r)
	}
	if _, e := os.Stat(filepath.Join(home, ".agents", "skills", "aruba-sign", "SKILL.md")); e == nil {
		t.Fatal("wrote other targets before refusing")
	}
	// A state file that cannot be read is an error, never replaced by an empty one.
	os.WriteFile(statePath, []byte("{not json"), 0600)
	if r = runCLI(t, nil, env, "--json", "skill", "update"); r.code == 0 {
		t.Fatalf("corrupt state: %+v", r)
	}
	if b, _ := os.ReadFile(statePath); string(b) != "{not json" {
		t.Fatal("corrupt state replaced")
	}
	// A state file that is a FIFO must not block.
	fifo := filepath.Join(t.TempDir(), "fifo")
	if exec.Command("mkfifo", fifo).Run() == nil {
		if _, e := readSmallRegular(fifo, 10); e == nil {
			t.Fatal("FIFO read as state")
		}
	}
}

func TestSemverAndChecksums(t *testing.T) {
	for _, tc := range []struct {
		latest, current string
		newer           bool
	}{{"0.3.0", "0.2.0", true}, {"0.10.0", "0.9.9", true}, {"0.2.0", "0.2.0", false}, {"0.1.9", "0.2.0", false}, {"0.3.0", "dev", false}, {"0.3.0-rc.1", "0.2.0", false}} {
		if newerVersion(tc.latest, tc.current) != tc.newer {
			t.Errorf("%s vs %s", tc.latest, tc.current)
		}
	}
	sums := []byte("abc  a.tar.gz\nDEF *b.zip\n")
	if checksumFor(sums, "a.tar.gz") != "abc" || checksumFor(sums, "b.zip") != "def" || checksumFor(sums, "c") != "" {
		t.Fatal("checksums.txt parsing")
	}
}
