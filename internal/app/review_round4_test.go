package app

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

// sharedStringPDF references one object holding a large string n times, then
// appends a DSS-only revision.
func sharedStringPDF(n, size int) ([]byte, int64) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R /X 7 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Y << /Z 6 0 R >> >>", "<< >>", "<< >>",
		"<< /S (" + strings.Repeat("A", size) + ") >>",
		"[" + strings.Repeat("6 0 R ", n) + "]",
	}
	var offsets []int
	for i, s := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, s)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 8\n0000000000 65535 f \n")
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xref)
	signed := int64(b.Len())
	root := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R /X 7 0 R /DSS 8 0 R >>\nendobj\n")
	dss := b.Len()
	b.WriteString("8 0 obj\n<< /Certs [] >>\nendobj\n")
	xref2 := b.Len()
	fmt.Fprintf(&b, "xref\n1 1\n%010d 00000 n \n8 1\n%010d 00000 n \ntrailer\n<< /Size 9 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", root, dss, xref, xref2)
	return b.Bytes(), signed
}
func TestDSSCompareSharedObjectsIsLinear(t *testing.T) {
	data, signed := sharedStringPDF(1000, 1_000_000)
	start := time.Now()
	ok, e := dssOnlyUpdate(data, signed)
	if e != nil || !ok {
		t.Fatal("DSS-only update not recognised", ok, e)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatal("shared objects compared repeatedly", elapsed)
	}
}
func TestDSSCompareInlineChangeDetected(t *testing.T) {
	data, signed := sharedStringPDF(1, 10)
	// Change an inline dictionary inside an already compared object.
	tampered := bytes.Replace(data[signed:], []byte("/DSS 8 0 R"), []byte("/DSS 8 0 R /Extra << /Z 5 0 R >>"), 1)
	if _, e := dssOnlyUpdate(append(append([]byte{}, data[:signed]...), tampered...), signed); e == nil {
		t.Fatal("accepted change beyond DSS")
	}
}
func TestUnknownRemoteOutcomeDominatesExitCode(t *testing.T) {
	c, f, dir := integrationCLI(t)
	keyring.Set("aruba-sign", "test/otp", "otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8")
	cfg := Config{SchemaVersion: 1, Default: "test", Profiles: map[string]Profile{"test": {Store: "keychain", Key: "test", OTPKey: "test/otp", Endpoint: DefaultEndpoint, Domain: "firma"}}}
	if e := saveConfig(c.ConfigPath, cfg); e != nil {
		t.Fatal(e)
	}
	signs := 0
	c.clientFactory = func(string) (*SOAPClient, error) {
		return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
			if strings.Contains(string(b), "pkcs7signhash") {
				signs++
				if signs == 1 {
					// The request reached the provider; the answer is lost and the
					// next file then fails authentication before being sent.
					keyring.Delete("aruba-sign", "test/otp")
					return nil, errors.New("connection reset")
				}
			}
			return f.roundtrip(req)
		})}}, nil
	}
	var paths []string
	for _, n := range []string{"a.bin", "b.bin"} {
		p := filepath.Join(dir, n)
		os.WriteFile(p, []byte(n), 0600)
		paths = append(paths, p)
	}
	e := executeOperation(c, "sign", append([]string{"--session", "per-file", "--continue-on-error"}, paths...)...)
	if ExitCode(e) != 4 {
		t.Fatalf("exit=%d want 4: %v", ExitCode(e), e)
	}
}
func TestDryRunCountersignTimestampNeedsTSA(t *testing.T) {
	c, _, dir := integrationCLI(t)
	path := filepath.Join(dir, "signed.p7m")
	os.WriteFile(path, signCMS(t, []byte("content"), pki(t, false)), 0600)
	e := executeOperation(c, "countersign", "--dry-run", "--all-signatures", "--timestamp", "required", path)
	if ExitCode(e) != 2 {
		t.Fatalf("exit=%d want 2: %v", ExitCode(e), e)
	}
}
func TestProfileLockFollowsConfigSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "profiles.json")
	os.WriteFile(real, []byte("{}"), 0600)
	link := filepath.Join(dir, "link.json")
	if e := os.Symlink(real, link); e != nil {
		t.Skip("symlink unsupported")
	}
	unlock, e := profileLock(real, "p")
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	if _, e := profileLock(link, "p"); ExitCode(e) != 3 {
		t.Fatal("same profile locked twice through a symlinked config", e)
	}
}
