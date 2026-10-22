package app

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"image"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVisiblePAdESSendsAppearance(t *testing.T) {
	c, f, dir := integrationCLI(t)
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
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	logo := filepath.Join(dir, "logo.png")
	logoBytes := pngIDATImage(t)
	os.WriteFile(logo, logoBytes, 0600)
	if e := executeOperation(c, "sign", "--format", "pades", "--page", "1", "--rect", "50,60,250,120", "--text", "Firmato digitalmente", "--image", logo, path); e != nil {
		t.Fatal(safeError(e))
	}
	ops := sent.find("pdfsignatureV2")
	if len(ops) != 1 {
		t.Fatal("no PAdES request")
	}
	var order []string
	for _, child := range ops[0].Children {
		order = append(order, child.XMLName.Local)
	}
	if strings.Join(order, ",") != "SignRequestV2,Apparence,pdfprofile" {
		t.Fatal("element order", order)
	}
	want := map[string]string{"imageBin": base64.StdEncoding.EncodeToString(logoBytes), "leftx": "50", "lefty": "60", "rightx": "250", "righty": "120", "page": "1"}
	if lines := strings.Split(ops[0].Children[1].value("testo"), "\n"); len(lines) != 3 || lines[0] != "Firmato digitalmente" || !strings.HasPrefix(lines[2], "GMT") {
		t.Fatalf("custom first line: %q", lines)
	}
	var fields []string
	for _, child := range ops[0].Children[1].Children {
		fields = append(fields, child.XMLName.Local)
	}
	if strings.Join(fields, ",") != "imageBin,leftx,lefty,page,rightx,righty,testo,bScaleFont,bShowDateTime,preservePDFA" {
		t.Fatal("appearance order", fields)
	}
	for k, v := range want {
		if got := ops[0].Children[1].value(k); got != v {
			t.Fatalf("%s=%q want %q", k, got, v)
		}
	}
	if _, e := os.Stat(filepath.Join(dir, "input.signed.pdf")); e != nil {
		t.Fatal("visible PAdES output missing", e)
	}
}
func TestInvisiblePAdESHasNoAppearance(t *testing.T) {
	c, f, dir := integrationCLI(t)
	found := false
	c.clientFactory = func(string) (*SOAPClient, error) {
		return &SOAPClient{Endpoint: DefaultEndpoint, HTTP: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
			found = found || strings.Contains(string(b), "Apparence")
			return f.roundtrip(req)
		})}}, nil
	}
	path := filepath.Join(dir, "input.pdf")
	os.WriteFile(path, testPDF(), 0600)
	if e := executeOperation(c, "sign", "--format", "pades", path); e != nil || found {
		t.Fatal("invisible signature sent an appearance", e)
	}
}
func TestVisibleOptionsValidatedBeforeCredentials(t *testing.T) {
	c, f, dir := integrationCLI(t)
	pdfPath := filepath.Join(dir, "input.pdf")
	os.WriteFile(pdfPath, testPDF(), 0600)
	txt := filepath.Join(dir, "a.txt")
	os.WriteFile(txt, []byte("a"), 0600)
	for _, args := range [][]string{
		{"sign", "--format", "cades", "--rect", "50,60,250,120", txt},
		{"sign", "--format", "pades", "--text", "x", pdfPath},
		{"sign", "--format", "pades", "--page", "2", pdfPath},
		{"sign", "--format", "pades", "--rect", "250,60,50,120", pdfPath},
		{"sign", "--format", "pades", "--rect", "50,60,250", pdfPath},
		{"sign", "--format", "pades", "--rect", "500,700,700,800", pdfPath},
		{"sign", "--format", "pades", "--page", "2", "--rect", "50,60,250,120", pdfPath},
		{"sign", "--format", "pades", "--rect", "50,60,250,120", "--text", "a\nb", pdfPath},
		{"sign", "--format", "pades", "--image", txt, pdfPath},
		{"sign", "--format", "pades", "--rect", "50,60,250,120", "--image", txt, pdfPath},
		{"sign", "--format", "pades", "--rect", "50,60,250,120", "--image", filepath.Join(dir, "missing.png"), pdfPath},
	} {
		e := executeOperation(c, args[0], append([]string{"--dry-run"}, args[1:]...)...)
		if ExitCode(e) != 2 {
			t.Fatalf("%v: exit=%d %v", args, ExitCode(e), e)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("service contacted", f.calls)
	}
	if e := executeOperation(c, "sign", "--dry-run", "--format", "pades", "--rect", "50,60,250,120", pdfPath); e != nil {
		t.Fatal("valid visible dry-run rejected", e)
	}
}
func pngIDATImage(t *testing.T) []byte {
	var b bytes.Buffer
	if e := png.Encode(&b, image.NewGray(image.Rect(0, 0, 8, 8))); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
