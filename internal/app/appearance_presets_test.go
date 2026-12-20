package app

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppStyleText(t *testing.T) {
	rome := time.FixedZone("", 3600)
	at := time.Date(2026, 3, 26, 9, 43, 44, 0, rome)
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "IGNORED", Names: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{2, 5, 4, 42}, Value: "ANNA MARIA"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 4}, Value: "D'ANGELO-ROSSI"},
	}}}
	if got := appStyleText(cert, at); got != "Anna Maria D'Angelo-Rossi\n26.03.2026 09:43:44\nGMT+01:00" {
		t.Fatalf("%q", got)
	}
	summer := time.Date(2026, 10, 22, 16, 2, 39, 0, time.FixedZone("CEST", 7200))
	if got := appStyleText(&x509.Certificate{Subject: pkix.Name{CommonName: "MARIO ROSSI"}}, summer); got != "Mario Rossi\n22.10.2026 16:02:39\nGMT+02:00" {
		t.Fatalf("%q", got)
	}
}

// capturePAdES signs one PDF and returns the appearance drawn in the output
// and whether it carries an image.
func capturePAdES(t *testing.T, c *CLI, f *fakeAruba, args ...string) (string, bool, error) {
	if e := executeOperation(c, "sign", args...); e != nil {
		return "", false, e
	}
	in := args[len(args)-1]
	r, _ := signedOutput(t, filepath.Dir(in), strings.TrimSuffix(filepath.Base(in), ".pdf")+".signed.pdf")
	ap := widgetOn(t, r, 1).Key("AP").Key("N")
	return strings.Join(appearanceText(t, ap), "\n"), !ap.Key("Resources").Key("XObject").Key("Im1").IsNull(), nil
}
func setupAppearances(t *testing.T, c *CLI, dir string) string {
	logo := filepath.Join(dir, "logo.png")
	os.WriteFile(logo, pngIDATImage(t), 0600)
	for _, args := range [][]string{
		{"appearance", "add", "logo", "--image", logo},
		{"appearance", "add", "semplice"},
		{"profile", "set-appearances", "test", "--allow", "logo,semplice", "--default", "logo"},
	} {
		if e := Run(t.Context(), append([]string{"--config", c.ConfigPath}, args...), &bytes.Buffer{}, &bytes.Buffer{}); e != nil {
			t.Fatal(args, safeError(e))
		}
	}
	return logo
}
func TestVisibleSignatureUsesProfileAppearances(t *testing.T) {
	c, f, dir := integrationCLI(t)
	setupAppearances(t, c, dir)
	pdfPath := func(name string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, testPDF(), 0600)
		return p
	}
	// Default appearance of the profile: logo and app-style text.
	content, image, e := capturePAdES(t, c, f, "--format", "pades", "--rect", "225,448,405,503", pdfPath("a.pdf"))
	if e != nil {
		t.Fatal(safeError(e))
	}
	if lines := strings.Split(content, "\n"); !image || len(lines) != 3 || lines[0] != "Test Signer" || !strings.HasPrefix(lines[2], "GMT") {
		t.Fatalf("app style missing: %q", content)
	}
	// Named appearance without logo.
	content, image, e = capturePAdES(t, c, f, "--format", "pades", "--rect", "225,448,405,503", "--appearance", "semplice", pdfPath("b.pdf"))
	if e != nil || image || !strings.HasPrefix(content, "Test Signer\n") {
		t.Fatal("plain appearance", e, content)
	}
}
func TestAppearanceRestrictedPerProfile(t *testing.T) {
	c, f, dir := integrationCLI(t)
	setupAppearances(t, c, dir)
	logo16 := filepath.Join(dir, "marchio.png")
	os.WriteFile(logo16, pngIDATImage(t), 0600)
	if e := Run(t.Context(), []string{"--config", c.ConfigPath, "appearance", "add", "marchio", "--image", logo16}, &bytes.Buffer{}, &bytes.Buffer{}); e != nil {
		t.Fatal(safeError(e))
	}
	p := filepath.Join(dir, "a.pdf")
	os.WriteFile(p, testPDF(), 0600)
	for _, args := range [][]string{
		{"--dry-run", "--format", "pades", "--rect", "225,448,405,503", "--appearance", "marchio", p},
		{"--dry-run", "--format", "pades", "--rect", "225,448,405,503", "--appearance", "missing", p},
		{"--dry-run", "--format", "pades", "--rect", "225,448,405,503", "--appearance", "logo", "--image", logo16, p},
		{"--dry-run", "--format", "pades", "--appearance", "logo", p},
	} {
		if e := executeOperation(c, "sign", args...); ExitCode(e) != 2 {
			t.Fatalf("%v: exit=%d %v", args, ExitCode(e), e)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("service contacted", f.calls)
	}
	for _, args := range [][]string{
		{"profile", "set-appearances", "test", "--allow", "logo", "--default", "semplice"},
		{"profile", "set-appearances", "test", "--allow", "unknown"},
		{"appearance", "add", "bad", "--image", filepath.Join(dir, "a.pdf")},
	} {
		if e := Run(t.Context(), append([]string{"--config", c.ConfigPath}, args...), &bytes.Buffer{}, &bytes.Buffer{}); ExitCode(e) != 2 {
			t.Fatalf("%v accepted: %v", args, e)
		}
	}
}
func TestSaveConfigKeepsSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	link := filepath.Join(dir, "link.json")
	if e := saveConfig(real, Config{SchemaVersion: 1, Profiles: map[string]Profile{}}); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(real, link); e != nil {
		t.Skip("symlink unsupported")
	}
	if e := saveConfig(link, Config{SchemaVersion: 1, Default: "x", Profiles: map[string]Profile{}}); e != nil {
		t.Fatal(e)
	}
	if fi, e := os.Lstat(link); e != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced by a regular file")
	}
	if c, e := loadConfig(real); e != nil || c.Default != "x" {
		t.Fatal("target not updated", c, e)
	}
}
func TestAllowListCannotBeBypassed(t *testing.T) {
	c, f, dir := integrationCLI(t)
	logo := setupAppearances(t, c, dir)
	p := filepath.Join(dir, "a.pdf")
	os.WriteFile(p, testPDF(), 0600)
	run := func(args ...string) error {
		return Run(t.Context(), append([]string{"--config", c.ConfigPath}, args...), &bytes.Buffer{}, &bytes.Buffer{})
	}
	// Allow list with a default: an ad-hoc image is not allowed.
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--rect", "10,10,100,60", "--image", logo, p); ExitCode(e) != 2 {
		t.Fatal("--image bypassed the allow list", e)
	}
	// Allow list without a default: an explicit appearance is required.
	if e := run("profile", "set-appearances", "test", "--allow", "logo", "--default", ""); e != nil {
		t.Fatal(safeError(e))
	}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--rect", "10,10,100,60", p); ExitCode(e) != 2 {
		t.Fatal("plain signature outside the allow list", e)
	}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--rect", "10,10,100,60", "--appearance", "logo", p); e != nil {
		t.Fatal("allowed appearance rejected", e)
	}
	// set-appearances changes only the given flags.
	if e := run("profile", "set-appearances", "test", "--default", "logo"); e != nil {
		t.Fatal(safeError(e))
	}
	_, cfg, _ := c.config()
	if got := cfg.Profiles["test"]; len(got.Appearances) != 1 || got.DefaultAppearance != "logo" {
		t.Fatal("set-appearances reset the allow list", got)
	}
	// No allow list: any image is fine.
	if e := run("profile", "set-appearances", "test", "--allow", "", "--default", ""); e != nil {
		t.Fatal(safeError(e))
	}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--rect", "10,10,100,60", "--image", logo, p); e != nil {
		t.Fatal("free image rejected without allow list", e)
	}
	if len(f.calls) != 0 {
		t.Fatal("service contacted", f.calls)
	}
}
func TestSaveConfigRefusesDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link.json")
	if e := os.Symlink(filepath.Join(dir, "missing", "real.json"), link); e != nil {
		t.Skip("symlink unsupported")
	}
	if e := saveConfig(link, Config{SchemaVersion: 1, Profiles: map[string]Profile{}}); e == nil {
		t.Fatal("dangling symlink replaced")
	}
	if fi, e := os.Lstat(link); e != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced by a regular file")
	}
}
