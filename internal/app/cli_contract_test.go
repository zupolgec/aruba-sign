package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	builtOnce sync.Once
	builtPath string
	builtErr  error
)

// cliBinary builds the real command once, so these tests see exactly what a
// script or an agent sees: streams, exit codes and signals.
func TestMain(m *testing.M) {
	code := m.Run()
	if builtPath != "" {
		os.RemoveAll(filepath.Dir(builtPath))
	}
	os.Exit(code)
}

func cliBinary(t *testing.T) string {
	t.Helper()
	builtOnce.Do(func() {
		dir, e := os.MkdirTemp("", "aruba-sign-bin-")
		if e != nil {
			builtErr = e
			return
		}
		builtPath = filepath.Join(dir, "aruba-sign")
		args := []string{"build", "-o", builtPath}
		if raceEnabled {
			// The binary shares the suite's race detector, so data races in
			// signal handling fail the tests instead of passing unseen.
			args = append(args, "-race")
		}
		out, e := exec.Command("go", append(args, "../../cmd/aruba-sign")...).CombinedOutput()
		if e != nil {
			builtErr = errors.New(string(out))
		}
	})
	if builtErr != nil {
		t.Fatal(builtErr)
	}
	return builtPath
}

type cliRun struct {
	code           int
	stdout, stderr string
}

func runCLI(t *testing.T, stdin []byte, env []string, args ...string) cliRun {
	t.Helper()
	cmd := exec.Command(cliBinary(t), args...)
	cmd.Env = append(cleanEnv(), env...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errout
	e := cmd.Run()
	code := 0
	if ee, ok := e.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if e != nil {
		t.Fatal(e)
	}
	return cliRun{code, out.String(), errout.String()}
}

func cleanEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "NO_COLOR", "FORCE_COLOR", "TERM", "CI", "ARUBA_SIGN_NO_INPUT":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "XDG_CONFIG_HOME="+os.TempDir()+"/aruba-sign-contract-none")
}

type errorEnvelope struct {
	SchemaVersion int `json:"schema_version"`
	Error         struct {
		Kind     string `json:"kind"`
		Message  string `json:"message"`
		Hint     string `json:"hint"`
		ExitCode int    `json:"exit_code"`
	} `json:"error"`
}

// jsonError asserts the machine-mode failure contract: nothing on stdout and
// exactly one JSON error object on stderr.
func jsonError(t *testing.T, r cliRun, code int) errorEnvelope {
	t.Helper()
	if r.code != code {
		t.Fatalf("exit %d, want %d: %q %q", r.code, code, r.stdout, r.stderr)
	}
	if r.stdout != "" {
		t.Fatalf("stdout must stay empty on error: %q", r.stdout)
	}
	var env errorEnvelope
	dec := json.NewDecoder(strings.NewReader(r.stderr))
	if e := dec.Decode(&env); e != nil {
		t.Fatalf("stderr is not one JSON error: %q", r.stderr)
	}
	if dec.More() || env.SchemaVersion != 1 || env.Error.Message == "" || env.Error.Kind == "" || env.Error.ExitCode != code {
		t.Fatalf("bad error envelope: %q", r.stderr)
	}
	return env
}

func TestCLIUsageErrorsNameTheFix(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.pdf")
	os.WriteFile(file, testPDF(), 0600)

	r := runCLI(t, nil, nil, "frima", file)
	if r.code != 2 || !strings.HasPrefix(r.stderr, "error: ") || !strings.Contains(r.stderr, `"frima"`) || !strings.Contains(r.stderr, "aruba-sign --help") || r.stdout != "" {
		t.Fatalf("unknown command: %+v", r)
	}
	env := jsonError(t, runCLI(t, nil, nil, "frima", "--json"), 2)
	if env.Error.Kind != "usage" || !strings.Contains(env.Error.Hint, "aruba-sign --help") {
		t.Fatalf("unknown command JSON: %+v", env)
	}

	// --json applies even when an earlier flag stops parsing.
	jsonError(t, runCLI(t, nil, nil, "verify", "--nope", "--json", file), 2)
	jsonError(t, runCLI(t, nil, nil, "--json", "verify", "--nope", file), 2)

	for args, valid := range map[string]string{"verify --policy xyz": "integrity", "timestamp --format xyz": "tsr"} {
		r := runCLI(t, nil, nil, append(strings.Fields(args), file)...)
		if r.code != 2 || !strings.Contains(r.stderr, valid) || strings.Contains(r.stderr, "xyz") {
			t.Fatalf("%s: %+v", args, r)
		}
	}

	// What the parser really read decides the mode, not a raw scan.
	r = runCLI(t, nil, nil, "verify", "--json", "--profile", "--json=false", "--policy", "integrity", "--offline", file)
	if r.code != 5 || r.stderr != "" || !strings.HasPrefix(r.stdout, "{") {
		t.Fatalf("parsed --json: %+v", r)
	}
	if r := runCLI(t, nil, nil, "verify", "-x", file); !strings.Contains(r.stderr, "opzione sconosciuta -x") {
		t.Fatalf("shorthand: %+v", r)
	}
	for _, args := range [][]string{{"sign", "--format", "xyz"}, {"sign", "--session", "xyz"}, {"sign", "--timestamp", "xyz"}, {"sign", "--format", "pades", "--certify", "xyz"}} {
		r := runCLI(t, nil, nil, append(args, file)...)
		flag := args[1]
		if len(args) > 3 {
			flag = args[3]
		}
		if r.code != 2 || !strings.Contains(r.stderr, flag) || strings.Contains(r.stderr, "xyz") {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	for _, args := range [][]string{
		{"sign", "--format", "cades", "--certify", "1"},
		{"cosign", "--format", "pades", "--certify", "1"},
		{"countersign", "--certify", "1"},
		{"timestamp", "--format", "pades", "--certify", "1"},
	} {
		env = jsonError(t, runCLI(t, nil, nil, append(append([]string{"--json"}, args...), file)...), 2)
		if env.Error.Kind != "certify" {
			t.Fatalf("%v: got kind=%q, want certify", args, env.Error.Kind)
		}
	}
	// --certify stays hidden from cosign --help.
	if h := runCLI(t, nil, nil, "cosign", "--help"); h.code != 0 || strings.Contains(h.stdout, "--certify") {
		t.Fatalf("cosign --help should hide --certify: %+v", h)
	}

	r = runCLI(t, nil, nil, "verify", "--nope", file)
	if r.code != 2 || !strings.HasPrefix(r.stderr, "error: ") || !strings.Contains(r.stderr, "--nope") || !strings.Contains(r.stderr, "aruba-sign verify --help") {
		t.Fatalf("unknown flag: %+v", r)
	}
	if strings.Contains(r.stderr, "pflag") || strings.Contains(r.stderr, "dettagli sensibili") {
		t.Fatalf("internal type leaked: %q", r.stderr)
	}

	// A wrong value is named by its flag, never echoed: it could be a code
	// typed in the wrong place.
	r = runCLI(t, nil, nil, "sign", "--otp-fd", "123456x", file)
	if r.code != 2 || !strings.Contains(r.stderr, "--otp-fd") || strings.Contains(r.stderr, "123456x") {
		t.Fatalf("invalid value: %+v", r)
	}

	env = jsonError(t, runCLI(t, nil, nil, "verify", "--json"), 2)
	if env.Error.Kind != "usage" || !strings.Contains(env.Error.Hint, "aruba-sign verify --help") {
		t.Fatalf("missing argument: %+v", env)
	}

	env = jsonError(t, runCLI(t, nil, nil, "verify", "--json", "--policy", "integrity", filepath.Join(dir, "missing.pdf")), 2)
	if env.Error.Kind != "input" {
		t.Fatalf("missing file: %+v", env)
	}
}

func TestCLIVerificationReportKeepsStderrQuietInJSON(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.pdf")
	os.WriteFile(file, testPDF(), 0600)

	r := runCLI(t, nil, nil, "verify", "--json", "--policy", "integrity", "--offline", file)
	if r.code != 5 || r.stderr != "" {
		t.Fatalf("JSON verify must leave stderr empty: %+v", r)
	}
	var report Report
	if json.Unmarshal([]byte(r.stdout), &report) != nil || len(report.Results) != 1 || report.Results[0].Outcome != "unsigned" {
		t.Fatalf("report: %q", r.stdout)
	}

	r = runCLI(t, nil, nil, "verify", "--policy", "integrity", "--offline", file)
	if r.code != 5 || !strings.Contains(r.stdout, "unsigned") || !strings.HasPrefix(r.stderr, "error: ") {
		t.Fatalf("text verify: %+v", r)
	}
}

func TestCLIDashReadsStdinAndWritesStdout(t *testing.T) {
	content := []byte("contenuto originale\n")
	p7m := signCMS(t, content, pki(t, false))

	r := runCLI(t, p7m, nil, "inspect", "--json", "-")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("inspect -: %+v", r)
	}
	var report Report
	if json.Unmarshal([]byte(r.stdout), &report) != nil || report.Results[0].Input != "-" || report.Results[0].Verification == nil {
		t.Fatalf("inspect - report: %q", r.stdout)
	}

	r = runCLI(t, p7m, nil, "extract", "-", "--output", "-")
	if r.code != 0 || r.stdout != string(content) {
		t.Fatalf("extract - to stdout: %+v", r)
	}

	// Two uses of stdin are refused before reading it, even if it never ends.
	for _, args := range [][]string{{"inspect", "-", "-"}, {"verify", "--policy", "integrity", "--data", "-", "-"}} {
		cmd := exec.Command(cliBinary(t), append([]string{"--json"}, args...)...)
		cmd.Env = cleanEnv()
		stdin, _ := cmd.StdinPipe()
		var out, errout bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errout
		cmd.Start()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			t.Fatal(args, "waited for stdin")
		}
		stdin.Close()
		jsonError(t, cliRun{cmd.ProcessState.ExitCode(), out.String(), errout.String()}, 2)
	}
}

// A closed stdout is not a crash: the process returns from its writes, runs
// its cleanups and exits 1 without noise.
func TestCLIClosedStdout(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.pdf")
	os.WriteFile(file, testPDF(), 0600)
	for _, args := range [][]string{{"sign", "--dry-run", file}, {"--json", "sign", "--dry-run", file}, {"capabilities"}} {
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
			t.Fatalf("%v: exit %d (%s) %q", args, code, cmd.ProcessState, errout.String())
		}
	}
}

func TestCLIPromptsNeverRunInMachineMode(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "profiles.json")
	r := runCLI(t, nil, nil, "--config", config, "--json", "profile", "add", "srv", "--store", "none")
	var added map[string]any
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &added) != nil || added["profile"] != "srv" {
		t.Fatalf("profile add --json: %+v", r)
	}
	// --json forbids prompts even when a terminal would allow one; the error
	// names the flag that replaces the prompt.
	env := jsonError(t, runCLI(t, nil, nil, "--config", config, "--json", "profile", "import-otp", "srv"), 2)
	if !strings.Contains(env.Error.Hint, "--secret-fd") {
		t.Fatalf("hint: %+v", env)
	}
	for _, env := range [][]string{{"CI=true"}, {"ARUBA_SIGN_NO_INPUT=1"}, nil} {
		r := runCLI(t, nil, env, "--config", config, "profile", "import-otp", "srv")
		if r.code != 2 || !strings.Contains(r.stderr, "--secret-fd") {
			t.Fatalf("%v: %+v", env, r)
		}
	}
	if r := runCLI(t, nil, nil, "--config", config, "--no-input", "profile", "import-otp", "srv"); r.code != 2 || !strings.Contains(r.stderr, "--secret-fd") {
		t.Fatalf("--no-input: %+v", r)
	}
}

func TestPromptPolicy(t *testing.T) {
	none := func(string) string { return "" }
	if !canPrompt(true, true, false, false, none) {
		t.Fatal("terminal without overrides must prompt")
	}
	for name, ok := range map[string]bool{
		"stdin not a terminal":  canPrompt(false, true, false, false, none),
		"stderr not a terminal": canPrompt(true, false, false, false, none),
		"--no-input":            canPrompt(true, true, true, false, none),
		"--json":                canPrompt(true, true, false, true, none),
		"CI":                    canPrompt(true, true, false, false, func(k string) string { return map[string]string{"CI": "1"}[k] }),
		"ARUBA_SIGN_NO_INPUT":   canPrompt(true, true, false, false, func(k string) string { return map[string]string{"ARUBA_SIGN_NO_INPUT": "1"}[k] }),
	} {
		if ok {
			t.Fatal(name, "must disable prompts")
		}
	}
}

func TestUnclassifiedErrorsExitOne(t *testing.T) {
	if ExitCode(errors.New("boom")) != 1 {
		t.Fatal("unclassified error must exit 1")
	}
	if m := SafeMessage(errors.New("secret token 123")); strings.Contains(m, "secret") {
		t.Fatal("unclassified message leaked:", m)
	}
}

func TestCLIColors(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.pdf")
	os.WriteFile(file, testPDF(), 0600)
	verify := []string{"verify", "--policy", "integrity", "--offline", file}
	colored := func(s string) bool { return strings.Contains(s, "\x1b[") }

	if r := runCLI(t, nil, nil, verify...); colored(r.stdout) || colored(r.stderr) {
		t.Fatalf("pipes get no color: %+v", r)
	}
	r := runCLI(t, nil, nil, append([]string{"--color", "always"}, verify...)...)
	if !colored(r.stdout) || !colored(r.stderr) || !strings.Contains(r.stdout, "unsigned") {
		t.Fatalf("--color always: %+v", r)
	}
	for _, tc := range []struct {
		env  []string
		args []string
		want bool
	}{
		{[]string{"FORCE_COLOR=1"}, nil, true},
		{[]string{"FORCE_COLOR=0"}, nil, false},
		{[]string{"NO_COLOR=1", "FORCE_COLOR=1"}, nil, false},
		{[]string{"NO_COLOR=1"}, []string{"--color=always"}, true},
		{[]string{"FORCE_COLOR=1"}, []string{"--color=never"}, false},
		{[]string{"FORCE_COLOR=1"}, []string{"--no-color"}, false},
	} {
		r := runCLI(t, nil, tc.env, append(tc.args, verify...)...)
		if colored(r.stdout) != tc.want {
			t.Fatalf("%v %v: %q", tc.env, tc.args, r.stdout)
		}
	}
	if r := runCLI(t, nil, []string{"FORCE_COLOR=1"}, append([]string{"--json"}, verify...)...); colored(r.stdout) {
		t.Fatal("JSON is never colored")
	}
	r = runCLI(t, nil, nil, "--color", "sometimes", "capabilities")
	if r.code != 2 || !strings.Contains(r.stderr, "auto, always, never") {
		t.Fatalf("invalid --color: %+v", r)
	}
}

func TestCLIRefusesAmbiguousInputs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.pdf")
	os.WriteFile(file, testPDF(), 0600)
	// A file literally named "-" must not be signed when "-" means stdin.
	os.WriteFile(filepath.Join(dir, "-"), []byte("x"), 0600)
	cmd := exec.Command(cliBinary(t), "--json", "sign", "--dry-run", "-")
	cmd.Dir = dir
	cmd.Env = cleanEnv()
	var out, errout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errout
	cmd.Stdin = strings.NewReader("other data")
	cmd.Run()
	env := jsonError(t, cliRun{cmd.ProcessState.ExitCode(), out.String(), errout.String()}, 2)
	if !strings.Contains(env.Error.Hint, "./-") {
		t.Fatalf("hint: %+v", env)
	}
	for _, fd := range []string{"0", "-5"} {
		jsonError(t, runCLI(t, nil, nil, "--json", "sign", "--dry-run", "--otp-fd", fd, file), 2)
	}
	jsonError(t, runCLI(t, nil, nil, "--json", "inspect", "--policy", "trusted", file), 2)

	// Flags parsed fine, the failure came later: the parsed --json decides.
	jsonError(t, runCLI(t, nil, nil, "verify", "--json", "--profile", "--json=false"), 2)
	jsonError(t, runCLI(t, nil, nil, "verify", "--json", "--profile", "--json=false", "--color", "err", file), 2)
}

func TestCLIClosedStdoutOnTextConfirmations(t *testing.T) {
	config := filepath.Join(t.TempDir(), "profiles.json")
	for _, args := range [][]string{{"--config", config, "profile", "add", "srv", "--store", "none"}, {"--version"}} {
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
			t.Fatalf("%v: exit %d %q", args, code, errout.String())
		}
	}
}
