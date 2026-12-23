//go:build unix

package app

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/zalando/go-keyring"
)

// secretFD returns the read end of a pipe holding content, as a server passes
// a secret on a private descriptor. The reader takes ownership of the fd.
func secretFD(t *testing.T, content string) int {
	t.Helper()
	var p [2]int
	if e := syscall.Pipe(p[:]); e != nil {
		t.Fatal(e)
	}
	if _, e := syscall.Write(p[1], []byte(content)); e != nil {
		t.Fatal(e)
	}
	syscall.Close(p[1])
	return p[0]
}

// noStoredSecrets makes every vault access observable: the native vault fails
// and a fake `op` leaves a marker if it ever runs.
func noStoredSecrets(t *testing.T) (opUsed func() bool) {
	t.Helper()
	keyring.MockInitWithError(errors.New("vault must not be used"))
	bin := t.TempDir()
	marker := filepath.Join(bin, "op-was-called")
	script := "#!/bin/sh\ntouch '" + marker + "'\nexit 1\n"
	if e := os.WriteFile(filepath.Join(bin, "op"), []byte(script), 0o755); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() bool {
		_, e := os.Stat(marker)
		return e == nil
	}
}

// credentialsCLI is integrationCLI with the given signing profile and a record
// of the identity sent with every SOAP request.
func credentialsCLI(t *testing.T, p Profile) (*CLI, *fakeAruba, string, *[][3]string) {
	t.Helper()
	c, f, dir := integrationCLI(t)
	if e := saveConfig(c.ConfigPath, Config{SchemaVersion: 1, Default: "srv", Profiles: map[string]Profile{"srv": p}}); e != nil {
		t.Fatal(e)
	}
	var sent [][3]string
	c.clientFactory = func(string) (*SOAPClient, error) {
		return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
			var env Element
			xml.Unmarshal(b, &env)
			sent = append(sent, [3]string{env.value("user"), env.value("userPWD"), env.value("otpPwd")})
			return f.roundtrip(req)
		})}}, nil
	}
	return c, f, dir, &sent
}

var serverProfile = Profile{Store: "none", Endpoint: DefaultEndpoint, Domain: "firma"}

const fdCredentials = `{"username": "fd-user", "password": "fd-password"}`

// TestCredentialsFDWithOTPFD is the Laravel call: credentials on fd 3 and the
// OTP on fd 4 of one invocation, with no secret stored on the server.
func TestCredentialsFDWithOTPFD(t *testing.T) {
	profiles := map[string]Profile{
		"server":    serverProfile,
		"keychain":  {Store: "keychain", Key: "test", Endpoint: DefaultEndpoint, Domain: "firma"},
		"1password": {Store: "1password", Account: "acct", Vault: "v", Item: "i", Endpoint: DefaultEndpoint, Domain: "firma"},
	}
	for name, p := range profiles {
		t.Run(name, func(t *testing.T) {
			c, f, dir, sent := credentialsCLI(t, p)
			opUsed := noStoredSecrets(t)
			a, b := filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")
			os.WriteFile(a, []byte("a"), 0o600)
			os.WriteFile(b, []byte("b"), 0o600)
			credFD, otpFD := secretFD(t, fdCredentials), secretFD(t, "12345678\n")
			if e := executeOperation(c, "sign", "--credentials-fd", strconv.Itoa(credFD), "--otp-fd", strconv.Itoa(otpFD), a, b); e != nil {
				t.Fatal(safeError(e))
			}
			if opUsed() {
				t.Fatal("1Password CLI invoked although credentials came from a descriptor")
			}
			if f.calls["opensession"] != 1 || f.calls["pkcs7signhash"] != 2 || f.calls["pkcs7signV2"] != 0 {
				t.Fatal(f.calls)
			}
			for _, id := range *sent {
				if id[0] != "fd-user" || id[1] != "fd-password" {
					t.Fatal("request without descriptor credentials", id[0])
				}
				if id[2] != "" && id[2] != "12345678" {
					t.Fatal("unexpected OTP sent")
				}
			}
			for _, in := range []string{a, b} {
				if _, e := os.Stat(in + ".p7m"); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}

func TestCredentialsFDCountersignAndCosign(t *testing.T) {
	c, f, dir, sent := credentialsCLI(t, serverProfile)
	opUsed := noStoredSecrets(t)
	original := signCMS(t, []byte("original"), pki(t, false))
	r, e := Verify(context.Background(), original, VerifyOptions{Policy: "integrity"})
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "signed.p7m")
	os.WriteFile(path, original, 0o600)
	if e := executeOperation(c, "countersign", "--signature", r.Signatures[0].ID, "--credentials-fd", strconv.Itoa(secretFD(t, fdCredentials)), "--otp-fd", strconv.Itoa(secretFD(t, "123456")), path); e != nil {
		t.Fatal(safeError(e))
	}
	if e := executeOperation(c, "cosign", "--credentials-fd", strconv.Itoa(secretFD(t, fdCredentials)), "--otp-fd", strconv.Itoa(secretFD(t, "654321")), path); e != nil {
		t.Fatal(safeError(e))
	}
	if f.calls["signhash"] != 1 || f.calls["pkcs7signhash"] != 1 || f.calls["addpkcs7sign"] != 0 || opUsed() {
		t.Fatal(f.calls)
	}
	for _, id := range *sent {
		if id[0] != "fd-user" || id[1] != "fd-password" {
			t.Fatal("request without descriptor credentials")
		}
	}
}

// Invalid combinations end with exit 2 before any network access, also in
// dry-run, which never reads the descriptors.
func TestCredentialsFDFlagRules(t *testing.T) {
	cases := map[string][]string{
		"no otp source":   {"--credentials-fd", "3"},
		"low descriptor":  {"--credentials-fd", "2", "--otp-fd", "4"},
		"same descriptor": {"--credentials-fd", "4", "--otp-fd", "4"},
	}
	for name, flags := range cases {
		for _, dry := range []bool{false, true} {
			t.Run(name+"/dry="+strconv.FormatBool(dry), func(t *testing.T) {
				c, f, dir, _ := credentialsCLI(t, serverProfile)
				opUsed := noStoredSecrets(t)
				in := filepath.Join(dir, "a.txt")
				os.WriteFile(in, []byte("a"), 0o600)
				args := append([]string{}, flags...)
				if dry {
					args = append(args, "--dry-run")
				}
				if e := executeOperation(c, "sign", append(args, in)...); ExitCode(e) != 2 {
					t.Fatal(e)
				}
				if len(f.calls) != 0 || opUsed() {
					t.Fatal("contacted a service or vault", f.calls)
				}
			})
		}
	}
	if (&CLI{}).operationCommand("timestamp").Flags().Lookup("credentials-fd") != nil {
		t.Fatal("timestamp must not accept --credentials-fd")
	}
}

func TestCredentialsFDContent(t *testing.T) {
	cases := map[string]string{
		"otp seed":         `{"username": "u", "password": "p", "otp_uri": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"}`,
		"empty otp seed":   `{"username": "u", "password": "p", "otp_uri": ""}`,
		"missing password": `{"username": "u"}`,
		"missing username": `{"password": "p"}`,
		"unknown field":    `{"username": "u", "password": "p", "domain": "x"}`,
		"not json":         `u:p`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			c, f, dir, _ := credentialsCLI(t, serverProfile)
			opUsed := noStoredSecrets(t)
			in := filepath.Join(dir, "a.txt")
			os.WriteFile(in, []byte("a"), 0o600)
			e := executeOperation(c, "sign", "--credentials-fd", strconv.Itoa(secretFD(t, content)), "--otp-fd", strconv.Itoa(secretFD(t, "123456")), in)
			if ExitCode(e) != 2 {
				t.Fatal(e)
			}
			if len(f.calls) != 0 || opUsed() {
				t.Fatal("contacted a service or vault", f.calls)
			}
			if bytes.Contains([]byte(safeError(e)), []byte("fd-")) || bytes.Contains(c.Out.(*bytes.Buffer).Bytes(), []byte("otpauth")) {
				t.Fatal("secret echoed")
			}
		})
	}
}

func TestDryRunDoesNotReadCredentialsFD(t *testing.T) {
	c, f, dir, _ := credentialsCLI(t, serverProfile)
	opUsed := noStoredSecrets(t)
	in := filepath.Join(dir, "a.txt")
	os.WriteFile(in, []byte("a"), 0o600)
	credFD, otpFD := secretFD(t, fdCredentials), secretFD(t, "123456")
	if e := executeOperation(c, "sign", "--dry-run", "--credentials-fd", strconv.Itoa(credFD), "--otp-fd", strconv.Itoa(otpFD), in); e != nil {
		t.Fatal(safeError(e))
	}
	for fd, want := range map[int]string{credFD: fdCredentials, otpFD: "123456"} {
		got, e := readFD(fd)
		if e != nil || string(got) != want {
			t.Fatal("dry-run consumed a descriptor")
		}
	}
	if len(f.calls) != 0 || opUsed() {
		t.Fatal(f.calls)
	}
}

func TestServerProfileNeedsCredentialsFD(t *testing.T) {
	c, f, dir, _ := credentialsCLI(t, serverProfile)
	opUsed := noStoredSecrets(t)
	in := filepath.Join(dir, "a.txt")
	os.WriteFile(in, []byte("a"), 0o600)
	if e := executeOperation(c, "sign", "--otp-fd", strconv.Itoa(secretFD(t, "123456")), in); ExitCode(e) != 2 {
		t.Fatal(e)
	}
	if len(f.calls) != 0 || opUsed() {
		t.Fatal(f.calls)
	}
}

// Two holders signing through one server profile must not share the profile
// lock: it belongs to the Aruba account, the username of the descriptor.
func TestServerProfileLockPerHolder(t *testing.T) {
	c, _, dir, _ := credentialsCLI(t, serverProfile)
	noStoredSecrets(t)
	unlock, e := profileLock(c.ConfigPath, "|||other-user")
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	in := filepath.Join(dir, "a.txt")
	os.WriteFile(in, []byte("a"), 0o600)
	if e := executeOperation(c, "sign", "--credentials-fd", strconv.Itoa(secretFD(t, fdCredentials)), "--otp-fd", strconv.Itoa(secretFD(t, "123456")), in); e != nil {
		t.Fatal(safeError(e))
	}
	unlockSame, e := profileLock(c.ConfigPath, "|||fd-user")
	if e != nil {
		t.Fatal(e)
	}
	defer unlockSame()
	in = filepath.Join(dir, "b.txt")
	os.WriteFile(in, []byte("b"), 0o600)
	if e := executeOperation(c, "sign", "--credentials-fd", strconv.Itoa(secretFD(t, fdCredentials)), "--otp-fd", strconv.Itoa(secretFD(t, "654321")), in); ExitCode(e) != 3 {
		t.Fatal("same holder not serialised", e)
	}
}

func TestProfileAddServerAndTSA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	var out, errout bytes.Buffer
	if e := Run(context.Background(), []string{"--config", path, "profile", "add", "srv", "--store", "none", "--certificate", "AS0"}, &out, &errout); e != nil {
		t.Fatal(safeError(e))
	}
	if e := Run(context.Background(), []string{"--config", path, "profile", "add", "tsa", "--store", "none", "--tsa-url", "https://tsa.example.test/tsa"}, &out, &errout); e != nil {
		t.Fatal(safeError(e))
	}
	cfg, e := loadConfig(path)
	if e != nil {
		t.Fatal(e)
	}
	srv, tsa := cfg.Profiles["srv"], cfg.Profiles["tsa"]
	if srv.Store != "none" || srv.TSAURL != "" || srv.Certificate != "AS0" || srv.Endpoint != DefaultEndpoint || srv.Key != "" || srv.Item != "" {
		t.Fatal("bad server profile", srv)
	}
	if tsa.Store != "none" || tsa.TSAURL == "" {
		t.Fatal("bad TSA profile", tsa)
	}
}
