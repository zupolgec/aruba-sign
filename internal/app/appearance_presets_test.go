package app

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/xml"
	"io"
	"net/http"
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

// capturePAdES signs one PDF and returns the Apparence element sent to ARSS.
func capturePAdES(t *testing.T, c *CLI, f *fakeAruba, args ...string) (Element, error) {
	var sent Element
	c.clientFactory = func(string) (*SOAPClient, error) {
		return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
			if strings.Contains(string(b), "pdfsignatureV2") {
				xml.Unmarshal(b, &sent)
			}
			return f.roundtrip(req)
		})}}, nil
	}
	e := executeOperation(c, "sign", args...)
	ops := sent.find("Apparence")
	if len(ops) == 0 {
		return Element{}, e
	}
	return ops[0], e
}
func setupAppearances(t *testing.T, c *CLI, dir string) string {
	logo := filepath.Join(dir, "way.png")
	os.WriteFile(logo, pngIDATImage(t), 0600)
	for _, args := range [][]string{
		{"appearance", "add", "way", "--image", logo},
		{"appearance", "add", "semplice"},
		{"profile", "set-appearances", "test", "--allow", "way,semplice", "--default", "way"},
	} {
		if e := Run(t.Context(), append([]string{"--config", c.ConfigPath}, args...), &bytes.Buffer{}, &bytes.Buffer{}); e != nil {
			t.Fatal(args, safeError(e))
		}
	}
	return logo
}
func TestVisibleSignatureUsesProfileAppearances(t *testing.T) {
	c, f, dir := integrationCLI(t)
	logo := setupAppearances(t, c, dir)
	logoBytes, _ := os.ReadFile(logo)
	pdfPath := func(name string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, testPDF(), 0600)
		return p
	}
	// Default appearance of the profile: logo, app-style text, scaled font.
	a, e := capturePAdES(t, c, f, "--format", "pades", "--rect", "225,448,405,503", pdfPath("a.pdf"))
	if e != nil {
		t.Fatal(safeError(e))
	}
	var fields []string
	for _, child := range a.Children {
		fields = append(fields, child.XMLName.Local)
	}
	if strings.Join(fields, ",") != "imageBin,leftx,lefty,page,rightx,righty,testo,bScaleFont,bShowDateTime,preservePDFA" {
		t.Fatal("appearance fields", fields)
	}
	if a.value("bScaleFont") != "true" || a.value("bShowDateTime") != "false" || a.value("preservePDFA") != "true" || len(strings.Split(a.value("testo"), "\n")) != 3 || !strings.HasPrefix(a.value("testo"), "Test Signer\n") {
		t.Fatalf("app style missing: %+v", a)
	}
	_ = logoBytes
	// Named appearance without logo.
	a, e = capturePAdES(t, c, f, "--format", "pades", "--rect", "225,448,405,503", "--appearance", "semplice", pdfPath("b.pdf"))
	if e != nil || len(a.find("imageBin")) != 0 || a.value("testo") == "" {
		t.Fatal("plain appearance", e, a)
	}
}
func TestAppearanceRestrictedPerProfile(t *testing.T) {
	c, f, dir := integrationCLI(t)
	setupAppearances(t, c, dir)
	logo16 := filepath.Join(dir, "16bit.png")
	os.WriteFile(logo16, pngIDATImage(t), 0600)
	if e := Run(t.Context(), []string{"--config", c.ConfigPath, "appearance", "add", "16bit", "--image", logo16}, &bytes.Buffer{}, &bytes.Buffer{}); e != nil {
		t.Fatal(safeError(e))
	}
	p := filepath.Join(dir, "a.pdf")
	os.WriteFile(p, testPDF(), 0600)
	for _, args := range [][]string{
		{"--dry-run", "--format", "pades", "--rect", "225,448,405,503", "--appearance", "16bit", p},
		{"--dry-run", "--format", "pades", "--rect", "225,448,405,503", "--appearance", "missing", p},
		{"--dry-run", "--format", "pades", "--rect", "225,448,405,503", "--appearance", "way", "--image", logo16, p},
		{"--dry-run", "--format", "pades", "--appearance", "way", p},
	} {
		if e := executeOperation(c, "sign", args...); ExitCode(e) != 2 {
			t.Fatalf("%v: exit=%d %v", args, ExitCode(e), e)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("service contacted", f.calls)
	}
	for _, args := range [][]string{
		{"profile", "set-appearances", "test", "--allow", "way", "--default", "semplice"},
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
	if e := run("profile", "set-appearances", "test", "--allow", "way", "--default", ""); e != nil {
		t.Fatal(safeError(e))
	}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--rect", "10,10,100,60", p); ExitCode(e) != 2 {
		t.Fatal("plain signature outside the allow list", e)
	}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--rect", "10,10,100,60", "--appearance", "way", p); e != nil {
		t.Fatal("allowed appearance rejected", e)
	}
	// set-appearances changes only the given flags.
	if e := run("profile", "set-appearances", "test", "--default", "way"); e != nil {
		t.Fatal(safeError(e))
	}
	_, cfg, _ := c.config()
	if got := cfg.Profiles["test"]; len(got.Appearances) != 1 || got.DefaultAppearance != "way" {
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
