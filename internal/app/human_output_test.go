package app

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIHelpOverviewAndVersion(t *testing.T) {
	config := filepath.Join(t.TempDir(), "profiles.json")
	r := runCLI(t, nil, nil, "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "Uso:") || !strings.Contains(r.stdout, "Codici di uscita") || !strings.Contains(r.stdout, "Firma e marca:") || strings.Contains(r.stdout, "Usage:") {
		t.Fatalf("root help: %+v", r)
	}
	r = runCLI(t, nil, nil, "sign", "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "Esempi:") || !strings.Contains(r.stdout, "Opzioni globali:") || strings.Contains(r.stdout, "help for") {
		t.Fatalf("sign help: %+v", r)
	}
	// Bare command: a local overview, plain text without a terminal.
	r = runCLI(t, nil, nil, "--config", config)
	if r.code != 0 || !strings.Contains(r.stdout, "Nessun profilo configurato") || !strings.Contains(r.stdout, "aruba-sign help <comando>") || strings.Contains(r.stdout, "\x1b") {
		t.Fatalf("overview: %+v", r)
	}
	r = runCLI(t, nil, nil, "version", "--json")
	var v map[string]any
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &v) != nil || v["version"] == "" || v["os"] == "" || v["arch"] == "" {
		t.Fatalf("version: %+v", r)
	}
	// Compact JSON in pipes: one line.
	r = runCLI(t, nil, nil, "capabilities", "--json")
	if r.code != 0 || strings.Count(strings.TrimSpace(r.stdout), "\n") != 0 {
		t.Fatalf("compact JSON: %+v", r)
	}
}

func TestCLIHumanListsAndConfirmations(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "profiles.json")
	// An empty list: no rows on stdout, what to do on stderr, exit 0.
	r := runCLI(t, nil, nil, "--config", config, "profile", "list")
	if r.code != 0 || r.stdout != "" || !strings.Contains(r.stderr, "hint:") {
		t.Fatalf("empty list: %+v", r)
	}
	if r = runCLI(t, nil, nil, "--config", config, "profile", "add", "tsa", "--store", "none", "--tsa-url", "https://tsa.example.test/tsr"); r.code != 0 {
		t.Fatalf("add: %+v", r)
	}
	r = runCLI(t, nil, nil, "--config", config, "profile", "ls")
	if r.code != 0 || r.stdout != "tsa\tnone\tpredefinito\thttps://tsa.example.test/tsr\n" {
		t.Fatalf("TSV list: %q %+v", r.stdout, r)
	}
	r = runCLI(t, nil, nil, "--json", "--config", config, "appearance", "add", "semplice")
	var added map[string]any
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &added) != nil || added["appearance"] != "semplice" {
		t.Fatalf("appearance add returns the object: %+v", r)
	}
	if r = runCLI(t, nil, nil, "--config", config, "appearance", "list"); r.code != 0 || r.stdout != "semplice\t\n" {
		t.Fatalf("appearance list: %q", r.stdout)
	}
	if r = runCLI(t, nil, nil, "--config", config, "profile", "set-appearances", "tsa", "--allow", "semplice"); r.code != 0 || !strings.Contains(r.stdout, "semplice") {
		t.Fatalf("set-appearances: %+v", r)
	}
	if r = runCLI(t, nil, nil, "capabilities"); r.code != 0 || !strings.Contains(r.stdout, "cades\timplementata\n") || !strings.Contains(r.stdout, "pades-certify\timplementata\n") || !strings.Contains(r.stdout, "qualified\tnon supportata\n") {
		t.Fatalf("capabilities: %+v", r)
	}
}

func TestCLIMinorContractFixes(t *testing.T) {
	config := filepath.Join(t.TempDir(), "profiles.json")
	// An explicit negative descriptor is a mistake, not a request to prompt.
	jsonError(t, runCLI(t, nil, nil, "--json", "--config", config, "profile", "add", "k", "--store", "keychain", "--credentials-fd", "-2"), 2)
	jsonError(t, runCLI(t, nil, nil, "--json", "--config", config, "profile", "import-otp", "k", "--secret-fd", "-2"), 2)
	// The parser stopped at --nope, but --profile took "--json=false" as its value.
	jsonError(t, runCLI(t, nil, nil, "verify", "--json", "--profile", "--json=false", "--nope"), 2)
	// --no-color does not hide an invalid --color.
	if r := runCLI(t, nil, nil, "--color=oops", "--no-color", "capabilities"); r.code != 2 {
		t.Fatalf("invalid color accepted: %+v", r)
	}
	// Help on a closed pipe exits quietly with 1; on a read-only stdout it is
	// a write error, not a usage error.
	for _, args := range [][]string{{"--help"}, {"sign", "--help"}} {
		cmd := exec.Command(cliBinary(t), args...)
		cmd.Env = cleanEnv()
		pr, pw, _ := os.Pipe()
		pr.Close()
		cmd.Stdout = pw
		var errout bytes.Buffer
		cmd.Stderr = &errout
		cmd.Run()
		pw.Close()
		if code := cmd.ProcessState.ExitCode(); code != 1 || errout.Len() != 0 {
			t.Fatalf("%v on closed stdout: exit %d %q", args, code, errout.String())
		}
	}
	os.WriteFile(config+".ro", nil, 0600)
	readOnly, _ := os.Open(config + ".ro")
	defer readOnly.Close()
	cmd := exec.Command(cliBinary(t), "--json", "--version")
	cmd.Env = cleanEnv()
	cmd.Stdout = readOnly
	var errout bytes.Buffer
	cmd.Stderr = &errout
	cmd.Run()
	var env struct{ Error Error }
	if cmd.ProcessState.ExitCode() != 1 || json.Unmarshal(errout.Bytes(), &env) != nil || env.Error.Kind != "stdout" {
		t.Fatalf("read-only stdout: exit %d %q", cmd.ProcessState.ExitCode(), errout.String())
	}
}
