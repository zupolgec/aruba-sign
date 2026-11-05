package app

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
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

// testPDFPages builds an unsigned A4 PDF with n pages.
func testPDFPages(n int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	kids := []string{}
	for i := 0; i < n; i++ {
		kids = append(kids, fmt.Sprintf("%d 0 R", 4+i))
	}
	objects := []string{"<< /Type /Catalog /Pages 2 0 R >>", fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d /MediaBox [0 0 595 842] >>", strings.Join(kids, " "), n), "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}
	for i := 0; i < n; i++ {
		objects = append(objects, "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> >>")
	}
	offsets := []int{}
	for i, s := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, s)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return b.Bytes()
}

// recordPAdES captures every pdfsignatureV2 request and the OTP of every call.
func recordPAdES(c *CLI, f *fakeAruba, sent *[]Element, otps *[]string) {
	c.clientFactory = func(string) (*SOAPClient, error) {
		return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
			var env Element
			xml.Unmarshal(b, &env)
			if code := env.value("otpPwd"); code != "" && otps != nil {
				*otps = append(*otps, code)
			}
			if ops := env.find("pdfsignatureV2"); len(ops) == 1 && sent != nil {
				*sent = append(*sent, ops[0])
			}
			return f.roundtrip(req)
		})}}, nil
	}
}

func writePlacementFixture(t *testing.T, dir string) (plan, a, b string) {
	t.Helper()
	os.MkdirAll(filepath.Join(dir, "WP1"), 0o700)
	a = filepath.Join(dir, "WP1", "all 1.pdf")
	b = filepath.Join(dir, "WP1", "all 2.pdf")
	os.WriteFile(a, testPDFPages(3), 0o600)
	os.WriteFile(b, testPDFPages(1), 0o600)
	plan = filepath.Join(dir, "plan.json")
	os.WriteFile(plan, []byte(`{
 "WP1/all 1.pdf": {"page": 3, "rect": [340, 520, 510, 568], "anchor": "Il legale rappresentante"},
 "WP1/all 2.pdf": {"page": 1, "rect": [316, 71, 486, 119]},
 "WP1/not requested.pdf": {"page": 1, "rect": [1, 1, 2, 2]}
}`), 0o600)
	return
}

func TestPlacementsSignEachFileAtItsPositionInOneSession(t *testing.T) {
	c, f, dir := integrationCLI(t)
	plan, a, b := writePlacementFixture(t, dir)
	var sent []Element
	var otps []string
	recordPAdES(c, f, &sent, &otps)
	if e := executeOperation(c, "sign", "--format", "pades", "--placements", plan, a, b); e != nil {
		t.Fatal(safeError(e))
	}
	distinct := map[string]bool{}
	for _, code := range otps {
		distinct[code] = true
	}
	if f.calls["opensession"] != 1 || f.calls["pdfsignatureV2"] != 2 || len(distinct) != 1 {
		t.Fatal("one session and one OTP expected", f.calls, len(distinct))
	}
	want := [][5]string{{"3", "340", "520", "510", "568"}, {"1", "316", "71", "486", "119"}}
	for i, op := range sent {
		app := op.find("Apparence")
		if len(app) != 1 {
			t.Fatal("no appearance for file", i)
		}
		got := [5]string{app[0].value("page"), app[0].value("leftx"), app[0].value("lefty"), app[0].value("rightx"), app[0].value("righty")}
		if got != want[i] {
			t.Fatalf("file %d placed at %v, want %v", i, got, want[i])
		}
	}
	var report Report
	json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report)
	if len(report.Results) != 2 || report.Results[0].Placement == nil || report.Results[0].Placement.Page != 3 || report.Results[1].Placement.Rect != [4]int{316, 71, 486, 119} {
		t.Fatalf("placements missing from report: %+v", report.Results)
	}
	for _, p := range []string{a, b} {
		if _, e := os.Stat(strings.TrimSuffix(p, ".pdf") + ".signed.pdf"); e != nil {
			t.Fatal("output missing", e)
		}
	}
}

func TestPlacementsDryRunShowsPlanWithoutCredentials(t *testing.T) {
	c, f, dir := integrationCLI(t)
	plan, a, b := writePlacementFixture(t, dir)
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--placements", plan, a, b); e != nil {
		t.Fatal(safeError(e))
	}
	var report Report
	if e := json.Unmarshal(c.Out.(*bytes.Buffer).Bytes(), &report); e != nil {
		t.Fatal(e)
	}
	if len(report.Results) != 2 || report.Results[0].Outcome != "planned" || *report.Results[0].Placement != (Placement{Page: 3, Rect: [4]int{340, 520, 510, 568}}) || report.Results[1].Placement.Page != 1 {
		t.Fatalf("dry-run plan: %+v", report.Results)
	}
	if len(f.calls) != 0 {
		t.Fatal("service contacted", f.calls)
	}
	c.JSON = false
	c.Out = &bytes.Buffer{}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--placements", plan, a); e != nil {
		t.Fatal(safeError(e))
	}
	if out := c.Out.(*bytes.Buffer).String(); !strings.Contains(out, "pagina 3, riquadro 340,520,510,568") {
		t.Fatalf("text dry-run without placement:\n%s", out)
	}
}

func TestPlacementsValidatedBeforeCredentials(t *testing.T) {
	c, f, dir := integrationCLI(t)
	plan, a, b := writePlacementFixture(t, dir)
	other := filepath.Join(dir, "other.pdf")
	os.WriteFile(other, testPDFPages(1), 0o600)
	bad := func(body string) string {
		path := filepath.Join(t.TempDir(), "plan.json")
		os.WriteFile(path, []byte(body), 0o600)
		os.WriteFile(filepath.Join(filepath.Dir(path), "x.pdf"), testPDFPages(1), 0o600)
		return path
	}
	x := func(plan string) string { return filepath.Join(filepath.Dir(plan), "x.pdf") }
	cases := [][]string{
		{"--placements", plan, a, other},
		{"--placements", plan, "--rect", "1,1,2,2", a},
		{"--placements", plan, "--page", "1", a},
		{"--placements", filepath.Join(dir, "missing.json"), a},
	}
	for _, body := range []string{
		`{"x.pdf": {"page": 2, "rect": [10, 10, 50, 50]}}`,
		`{"x.pdf": {"page": 1, "rect": [500, 700, 700, 800]}}`,
		`{"x.pdf": {"page": 1, "rect": [10.5, 10, 50, 50]}}`,
		`{"x.pdf": {"rect": [10, 10, 50, 50]}}`,
		`{"x.pdf": {"page": 1}}`,
		`{"x.pdf": {"page": 1, "rect": [50, 10, 10, 50]}}`,
		`{"x.pdf": {"page": 1, "rect": [10, 10, 50, 50]}, "./x.pdf": {"page": 1, "rect": [10, 10, 50, 50]}}`,
		`[1, 2]`,
	} {
		p := bad(body)
		cases = append(cases, []string{"--placements", p, x(p)})
	}
	for _, args := range cases {
		e := executeOperation(c, "sign", append([]string{"--dry-run", "--format", "pades"}, args...)...)
		if ExitCode(e) != 2 {
			t.Fatalf("%v: exit=%d %v", args, ExitCode(e), e)
		}
	}
	txt := filepath.Join(dir, "a.txt")
	os.WriteFile(txt, []byte("a"), 0o600)
	if e := executeOperation(c, "sign", "--dry-run", "--format", "cades", "--placements", plan, txt); ExitCode(e) != 2 {
		t.Fatal("placements accepted for CAdES", e)
	}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--placements", plan, a, b); e != nil {
		t.Fatal("valid placements rejected", e)
	}
	if e := executeOperation(c, "sign", "--format", "pades", "--placements", plan, a, other); ExitCode(e) != 2 || !strings.Contains(safeError(e), "other.pdf") {
		t.Fatal("a missing placement must name the file", e)
	}
	if len(f.calls) != 0 {
		t.Fatal("service contacted", f.calls)
	}
}

// TestOTPWindowNotReusedAcrossInvocations reproduces Aruba code 0004: two
// separate commands a few seconds apart sent the same TOTP code.
func TestOTPWindowNotReusedAcrossInvocations(t *testing.T) {
	c, f, dir := integrationCLI(t)
	const period = 3
	secret, _ := json.Marshal(Credentials{User: "test-user", Password: "test-password", OTPURI: fmt.Sprintf("otpauth://totp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=%d", period)})
	keyring.Set("aruba-sign", "test", string(secret))
	var otps []string
	var at []time.Time
	c.clientFactory = func(string) (*SOAPClient, error) {
		return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
			var env Element
			xml.Unmarshal(b, &env)
			if code := env.value("otpPwd"); code != "" {
				otps = append(otps, code)
				at = append(at, time.Now())
			}
			return f.roundtrip(req)
		})}}, nil
	}
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		in := filepath.Join(dir, name)
		os.WriteFile(in, []byte(name), 0o600)
		if e := executeOperation(c, "sign", "--format", "cades", in); e != nil {
			t.Fatal(safeError(e))
		}
	}
	if len(otps) != 3 {
		t.Fatal("expected three OTPs", len(otps))
	}
	for i := 1; i < len(at); i++ {
		if at[i].Unix()/period == at[i-1].Unix()/period || otps[i] == otps[i-1] {
			t.Fatalf("OTP of window %d reused by invocation %d", at[i].Unix()/period, i)
		}
	}
	files, _ := os.ReadDir(dir)
	for _, entry := range files {
		if !strings.HasPrefix(entry.Name(), "profiles.json") {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, entry.Name()))
		for _, code := range otps {
			if bytes.Contains(b, []byte(code)) {
				t.Fatalf("OTP written to %s", entry.Name())
			}
		}
	}
}
func TestPlacementsRejectMalformedRect(t *testing.T) {
	dir := t.TempDir()
	for _, rect := range []string{"[10,10,50,50,999]", "[null,10,50,50]", "[10,10,50]"} {
		path := filepath.Join(dir, "placements.json")
		os.WriteFile(path, []byte(`{"a.pdf": {"page": 1, "rect": `+rect+`}}`), 0600)
		if _, e := loadPlacements(path); ExitCode(e) != 2 {
			t.Fatal("accepted rect", rect, e)
		}
	}
}
