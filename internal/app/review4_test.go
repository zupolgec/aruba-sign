package app

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A descriptor the caller did not pass may belong to the Go runtime: reading
// it would hang or crash. It must be refused at once, before anything is read.
func TestCLIRefusesDescriptorsNotPassed(t *testing.T) {
	config := filepath.Join(t.TempDir(), "profiles.json")
	file := filepath.Join(t.TempDir(), "a.pdf")
	os.WriteFile(file, testPDF(), 0600)
	for _, args := range [][]string{
		{"--json", "--config", config, "profile", "add", "k", "--store", "keychain", "--credentials-fd", "3"},
		{"--json", "--config", config, "profile", "add", "k", "--store", "keychain", "--credentials-fd", "4"},
		{"--json", "--config", config, "profile", "add", "k", "--store", "keychain", "--credentials-fd", "4294967296"},
		{"--json", "--config", config, "sign", "--dry-run", "--otp-fd", "4", file},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, cliBinary(t), args...)
		cmd.Env = cleanEnv()
		cmd.Stdin = strings.NewReader("stdin must not be read")
		var out, errout bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errout
		cmd.Run()
		timedOut := ctx.Err() != nil
		cancel()
		if timedOut {
			t.Fatalf("%v: hung", args)
		}
		jsonError(t, cliRun{cmd.ProcessState.ExitCode(), out.String(), errout.String()}, 2)
	}
}

// Only a well-formed final refusal proves that no mark exists.
func TestTSAAmbiguousRepliesStayUnknown(t *testing.T) {
	ctx := context.Background()
	reply := func(b []byte) TSAClient {
		return TSAClient{Request: func(context.Context, []byte) ([]byte, error) { return b, nil }}
	}
	status := func(n int) []byte {
		b, _ := asn1.Marshal(struct{ Status struct{ Value int } }{Status: struct{ Value int }{n}})
		return b
	}
	for name, tc := range map[string]struct {
		b    []byte
		code int
	}{
		"status is an octet string":    {[]byte{0x30, 0x05, 0x04, 0x03, 0x02, 0x01, 0x02}, 4},
		"waiting":                      {status(3), 4},
		"revocation warning":           {status(4), 4},
		"rejection":                    {status(2), 5},
		"rejection with invalid UTF-8": {[]byte{0x30, 0x0a, 0x30, 0x08, 0x02, 0x01, 0x02, 0x30, 0x03, 0x0c, 0x01, 0xff}, 4},
		"rejection with a reason":      {[]byte{0x30, 0x0b, 0x30, 0x09, 0x02, 0x01, 0x02, 0x30, 0x04, 0x0c, 0x02, 0x6e, 0x6f}, 5},
		"rejection with an extra NULL": {[]byte{0x30, 0x07, 0x30, 0x05, 0x02, 0x01, 0x02, 0x05, 0x00}, 4},
		"rejection with a token":       {append([]byte{0x30, 0x07}, append(status(2)[2:], 0x05, 0x00)...), 4},
	} {
		for via, run := range map[string]func(TSAClient) error{
			"token": func(c TSAClient) error { _, e := c.Token(ctx, []byte("data")); return e },
			"PAdES": func(c TSAClient) error { _, e := pdfTimestamp(ctx, testPDF(), c); return e },
		} {
			e := run(reply(tc.b))
			if ExitCode(e) != tc.code || tc.code == 4 && !remoteOutcomeUnknown(e) {
				t.Errorf("%s via %s: %v (exit %d)", name, via, e, ExitCode(e))
			}
		}
	}
}

// A destination that cannot take the result is refused before signing; if
// saving still fails after Aruba signed, the item must not invite a retry.
func TestOutputFailuresNeverInviteARetry(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions")
	}
	c, f, dir := integrationCLI(t)
	in := filepath.Join(dir, "a")
	os.WriteFile(in, []byte("a"), 0600)
	locked := filepath.Join(dir, "locked")
	os.Mkdir(locked, 0500)
	c.OutputDir = locked
	if e := executeOperation(c, "sign", in); ExitCode(e) != 2 || f.calls["pkcs7signhash"] != 0 {
		t.Fatal("unwritable destination not refused before signing:", e, f.calls)
	}

	c, f, dir = integrationCLI(t)
	in = filepath.Join(dir, "a")
	os.WriteFile(in, []byte("a"), 0600)
	out := filepath.Join(dir, "out")
	os.Mkdir(out, 0700)
	c.OutputDir = out
	c.clientFactory = func(string) (*SOAPClient, error) {
		os.Chmod(out, 0500) // the destination breaks while signing
		return f.client(), nil
	}
	defer os.Chmod(out, 0700)
	e := executeOperation(c, "sign", in)
	var report Report
	json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report)
	if ExitCode(e) != 4 || len(report.Results) != 1 || report.Results[0].Outcome != "unknown" || report.Results[0].ErrorKind != "issued_not_saved" || len(report.Results[0].Warnings) == 0 {
		t.Fatalf("exit %d %v %+v", ExitCode(e), e, report.Results)
	}
}

// A TSA address must not put secrets in the profile or in what agents read.
func TestTSAURLSecretsStayOut(t *testing.T) {
	config := filepath.Join(t.TempDir(), "profiles.json")
	jsonError(t, runCLI(t, nil, nil, "--json", "--config", config, "profile", "add", "t", "--store", "none", "--tsa-url", "https://user:pw@tsa.example.test/"), 2)
	jsonError(t, runCLI(t, nil, nil, "--json", "--config", config, "profile", "add", "t", "--store", "none", "--tsa-url", "http://tsa.example.test/"), 2)
	jsonError(t, runCLI(t, nil, nil, "--json", "--config", config, "profile", "add", "t", "--store", "none", "--tsa-url", "https://:443/tsr"), 2)
	saveConfig(config, Config{SchemaVersion: 1, Profiles: map[string]Profile{
		"old":  {Store: "none", TSAURL: "https://tsa.example.test/tsr?token=s3cr3t"},
		"bare": {Store: "none", TSAURL: "https://tsa.example.test/tsr?s3cr3t"},
	}})
	r := runCLI(t, nil, nil, "--json", "--config", config, "profile", "list")
	if r.code != 0 || strings.Contains(r.stdout, "s3cr3t") || !strings.Contains(r.stdout, "tsa.example.test") {
		t.Fatalf("list: %+v", r)
	}
}
