package app

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestDSSUpdateRejectsCatalogChanges(t *testing.T) {
	original := testPDF()
	tail := strings.Split(string(original), "startxref\n")
	previous, err := strconv.Atoi(strings.Fields(tail[len(tail)-1])[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []bool{false, true} {
		var b bytes.Buffer
		b.Write(original)
		root := b.Len()
		extra := ""
		if changed {
			extra = " /OpenAction [3 0 R /Fit]"
		}
		fmt.Fprintf(&b, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R /DSS 6 0 R%s >>\nendobj\n", extra)
		dss := b.Len()
		b.WriteString("6 0 obj\n<< /Certs [] >>\nendobj\n")
		xref := b.Len()
		fmt.Fprintf(&b, "xref\n1 1\n%010d 00000 n \n6 1\n%010d 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", root, dss, previous, xref)
		ok, e := dssOnlyUpdate(b.Bytes(), int64(len(original)))
		if changed && ok {
			t.Fatal("accepted extra catalog action as DSS-only")
		}
		if !changed && (!ok || e != nil) {
			t.Fatal("rejected pure DSS update", e)
		}
	}
}

func TestLocalArubaDSSRegression(t *testing.T) {
	b, e := os.ReadFile("../../test-output/go-live/sample.signed.pdf.unverified")
	if e != nil {
		t.Skip("optional local live fixture")
	}
	ok, e := dssOnlyUpdate(b, 20577)
	if !ok || e != nil {
		t.Fatal("Aruba DSS update", e)
	}
}

func TestPDFPermissionGuard(t *testing.T) {
	if e := pdfModificationAllowed(testPDF()); e != nil {
		t.Fatal(e)
	}
	original := testPDF()
	parts := strings.Split(string(original), "startxref\n")
	previous, e := strconv.Atoi(strings.Fields(parts[len(parts)-1])[0])
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	b.Write(original)
	root := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Perms << /DocMDP 6 0 R >> >>\nendobj\n")
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n1 1\n%010d 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", root, previous, xref)
	if e := pdfModificationAllowed(b.Bytes()); ExitCode(e) != 8 {
		t.Fatal("certified PDF was not rejected", e)
	}
}
