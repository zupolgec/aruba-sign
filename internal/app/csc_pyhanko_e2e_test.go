package app

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

// TestCSCEndToEndWithPyHanko runs the real independent pyHanko CSCSigner client
// (scripts/e2e_csc_pyhanko.py) against a live local `aruba-sign csc serve`
// instance backed by mock ARSS SignHash, then independently validates the
// produced PAdES PDF with:
//   1. pyHanko's own PDF signature validator (trusted against the synthetic CA),
//   2. aruba-sign's local verifier (`Verify`), and
//   3. Poppler `pdfsig` (when available on PATH).
func TestCSCEndToEndWithPyHanko(t *testing.T) {
	scriptPath, err := filepath.Abs("../../scripts/e2e_csc_pyhanko.py")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("missing E2E script %s: %v", scriptPath, err)
	}

	runnerCmd, runnerArgs := findPyHankoRunner(t, scriptPath)
	if runnerCmd == "" {
		if os.Getenv("ARUBA_SIGN_REQUIRE_PYHANKO") != "" {
			t.Fatal("ARUBA_SIGN_REQUIRE_PYHANKO is set but neither uv nor python3+pyhanko is available")
		}
		t.Skip("skipping real pyHanko E2E test: uv or python3 with pyhanko+aiohttp not available")
	}

	for _, tc := range []struct {
		name         string
		useTLS       bool
		useOAuth2    bool
		v1AuthFields bool
	}{
		{name: "http-oauth2-v2fields", useTLS: false, useOAuth2: true, v1AuthFields: false},
		{name: "https-bearer-v1compat", useTLS: true, useOAuth2: false, v1AuthFields: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			keyring.MockInit()
			const aiaURL = "http://ca.example.invalid/root.cer"
			signer := testPKIWithAIA(t, "Anna Verdi", aiaURL, false)

			secret, _ := json.Marshal(Credentials{
				User:     "test-user",
				Password: "test-password",
				OTPURI:   "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=1",
			})
			_ = keyring.Set("aruba-sign", "personale", string(secret))

			cfgPath := filepath.Join(dir, "profiles.json")
			if err := saveConfig(cfgPath, Config{
				SchemaVersion: 1,
				Default:       "personale",
				Profiles: map[string]Profile{
					"personale": {
						Store:     "keychain",
						Key:       "personale",
						Endpoint:  DefaultEndpoint,
						Domain:    "firma",
						OTPPeriod: 1,
					},
				},
			}); err != nil {
				t.Fatal(err)
			}

			fake := newCSCFakeAruba(t, signer)
			outR, outW := io.Pipe()
			var errBuf bytes.Buffer
			cli := &CLI{
				ConfigPath: cfgPath,
				JSON:       true,
				Out:        outW,
				Err:        &errBuf,
				clientFactory: func(string) (*SOAPClient, error) {
					return fake.client(), nil
				},
				revocationFetch: func(_ context.Context, addr, _ string, _ []byte, _ string) ([]byte, error) {
					if addr == aiaURL {
						return signer.Root.Raw, nil
					}
					return nil, fmt.Errorf("offline")
				},
			}

			serveArgs := []string{
				"--config", cfgPath, "--json", "--profile", "personale",
				"csc", "serve", "--listen", "127.0.0.1:0",
			}
			tlsOut := filepath.Join(dir, "csc-tls.pem")
			if tc.useTLS {
				serveArgs = append(serveArgs, "--tls", "--tls-cert-out", tlsOut)
			} else {
				serveArgs = append(serveArgs, "--tls=false")
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			serveDone := make(chan error, 1)
			go func() {
				err := cli.run(ctx, serveArgs)
				outW.Close()
				serveDone <- err
			}()

			var startup struct {
				URL     string `json:"url"`
				Token   string `json:"token"`
				TLSCert string `json:"tls_cert"`
			}
			if err := json.NewDecoder(outR).Decode(&startup); err != nil {
				cancel()
				<-serveDone
				t.Fatalf("startup JSON decode failed: %v (stderr=%s)", err, errBuf.String())
			}

			inPDF := filepath.Join(dir, "input.pdf")
			outPDF := filepath.Join(dir, "signed.pdf")
			caPEMPath := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(inPDF, testPDF(), 0600); err != nil {
				t.Fatal(err)
			}
			caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Root.Raw})
			if err := os.WriteFile(caPEMPath, caPEM, 0600); err != nil {
				t.Fatal(err)
			}

			pyArgs := append(append([]string(nil), runnerArgs...),
				"--url", startup.URL,
				"--credential", "personale",
				"--input", inPDF,
				"--output", outPDF,
				"--trust-root", caPEMPath,
			)
			if tc.useOAuth2 {
				pyArgs = append(pyArgs, "--use-oauth2")
			}
			if tc.useTLS {
				pyArgs = append(pyArgs, "--tls-ca", tlsOut)
			}
			if tc.v1AuthFields {
				pyArgs = append(pyArgs, "--v1-auth-fields")
			}

			cmd := exec.Command(runnerCmd, pyArgs...)
			cmd.Env = append(os.Environ(), "ARUBA_CSC_TOKEN="+startup.Token)
			var pyStdout, pyStderr bytes.Buffer
			cmd.Stdout = &pyStdout
			cmd.Stderr = &pyStderr
			pyErr := cmd.Run()
			cancel()
			if err := <-serveDone; err != nil {
				t.Fatalf("csc serve shutdown error: %v", err)
			}
			if pyErr != nil {
				t.Fatalf("pyHanko E2E failed: %v\nstdout:\n%s\nstderr:\n%s", pyErr, pyStdout.String(), pyStderr.String())
			}

			var pyRes struct {
				CSCSpecs   string `json:"csc_specs"`
				ChainLen   int    `json:"chain_len"`
				SCAL2      bool   `json:"scal2"`
				Validation struct {
					Intact  bool `json:"intact"`
					Valid   bool `json:"valid"`
					Trusted bool `json:"trusted"`
				} `json:"pyhanko_validation"`
			}
			if err := json.Unmarshal(pyStdout.Bytes(), &pyRes); err != nil {
				t.Fatalf("parse pyHanko output: %v\nstdout:\n%s\nstderr:\n%s", err, pyStdout.String(), pyStderr.String())
			}
			if pyRes.CSCSpecs != "2.0.0.0" || pyRes.ChainLen != 2 || !pyRes.SCAL2 {
				t.Fatalf("unexpected pyHanko CSC metadata: %+v", pyRes)
			}
			if !pyRes.Validation.Intact || !pyRes.Validation.Valid || !pyRes.Validation.Trusted {
				t.Fatalf("pyHanko validation not trusted/valid: %+v", pyRes.Validation)
			}

			// Verify ARSS received ONLY hash signing (SignHash), zero full-document uploads, and cached listCert!
			if fake.callCount("signhash") != 1 || fake.callCount("opensession") != 1 || fake.callCount("closesession") != 1 {
				t.Fatalf("unexpected ARSS signing calls: %+v", fake.calls)
			}
			if fake.callCount("listCert") != 1 {
				t.Fatalf("expected 1 cached listCert call, got %d", fake.callCount("listCert"))
			}

			// Independent validator #2: aruba-sign's own verifier.
			signedBytes, err := os.ReadFile(outPDF)
			if err != nil {
				t.Fatal(err)
			}
			v, err := Verify(context.Background(), signedBytes, VerifyOptions{Policy: "integrity", Offline: true})
			if err != nil || v.Outcome != "valid" || len(v.Signatures) != 1 {
				t.Fatalf("aruba-sign Verify failed: err=%v report=%+v", err, v)
			}
			if v.Signatures[0].CertificateSHA256 != fingerprint(signer.Cert.Raw) {
				t.Fatalf("certificate mismatch: got %s, want %s", v.Signatures[0].CertificateSHA256, fingerprint(signer.Cert.Raw))
			}

			// Independent validator #3: Poppler pdfsig (when installed).
			if pdfsigPath, err := exec.LookPath("pdfsig"); err == nil {
				out, _ := exec.Command(pdfsigPath, "-nocert", outPDF).CombinedOutput()
				text := string(out)
				if !strings.Contains(text, "Signature is Valid.") {
					t.Fatalf("pdfsig did not report Signature is Valid:\n%s", text)
				}
			}
		})
	}
}

func findPyHankoRunner(t *testing.T, scriptPath string) (string, []string) {
	t.Helper()
	if uv, err := exec.LookPath("uv"); err == nil {
		// Probe quickly whether uv can import pyhanko (using local cache / env).
		probe := exec.Command(uv, "run", "--with", "pyhanko", "--with", "aiohttp", "python", "-c", "import pyhanko, aiohttp")
		if err := probe.Run(); err == nil {
			return uv, []string{"run", "--with", "pyhanko", "--with", "aiohttp", "python", scriptPath}
		}
	}
	if py, err := exec.LookPath("python3"); err == nil {
		probe := exec.Command(py, "-c", "import pyhanko, aiohttp")
		if err := probe.Run(); err == nil {
			return py, []string{scriptPath}
		}
	}
	return "", nil
}
