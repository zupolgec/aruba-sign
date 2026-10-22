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

// visibleSignedPDF mimics Aruba: a visible signature widget, then an unsigned
// revision adding DSS and default AcroForm DA/DR.
func visibleSignedPDF(widget, extraField string) ([]byte, int64) {
	return visibleSignedPDFWith(widget, extraField, false, "")
}

// visibleSignedPDFWith can place the extra widget only in the page Annots
// (not in AcroForm Fields) and add AcroForm entries such as NeedAppearances.
func visibleSignedPDFWith(widget, extraField string, pageOnly bool, acroExtra string) ([]byte, int64) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	fields := "[6 0 R]"
	if extraField != "" && !pageOnly {
		fields = "[6 0 R 8 0 R]"
	}
	annots := "[6 0 R]"
	if extraField != "" {
		annots = "[6 0 R 8 0 R]"
	}
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields " + fields + " /SigFlags 3" + acroExtra + " >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Annots " + annots + " >>",
		"<< >>", "<< >>",
		widget,
		"<< /Type /XObject /Subtype /Form /BBox [0 0 180 55] /Length 0 >>\nstream\n\nendstream",
	}
	if extraField != "" {
		objects = append(objects, extraField)
	}
	var offsets []int
	for i, s := range objects {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, s)
	}
	size := len(objects) + 1
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", size)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", size, xref)
	signed := int64(b.Len())
	root := b.Len()
	fmt.Fprintf(&b, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields %s /SigFlags 3%s /DA (/Helv 0 Tf 0 g ) /DR << /Font << /Helv %d 0 R >> >> >> /DSS %d 0 R >>\nendobj\n", fields, acroExtra, size, size+1)
	font := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n", size)
	dss := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<< /Certs [] >>\nendobj\n", size+1)
	xref2 := b.Len()
	fmt.Fprintf(&b, "xref\n1 1\n%010d 00000 n \n%d 2\n%010d 00000 n \n%010d 00000 n \ntrailer\n<< /Size %d /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", root, size, font, dss, size+2, xref, xref2)
	return b.Bytes(), signed
}
func TestDSSUpdateVisibleSignatureDefaults(t *testing.T) {
	const withAP = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [225 448 405 503] /F 132 /P 3 0 R /AP << /N 7 0 R >> >>"
	const withoutAP = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [225 448 405 503] /F 132 /P 3 0 R >>"
	const textField = "<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [50 50 200 70] /P 3 0 R >>"
	for _, tc := range []struct {
		name, widget, extra string
		want                bool
	}{
		{"visible with appearance", withAP, "", true},
		{"visible without appearance", withoutAP, "", false},
		{"other form field", withAP, textField, false},
	} {
		data, signed := visibleSignedPDF(tc.widget, tc.extra)
		ok, e := dssOnlyUpdate(data, signed)
		if (ok && e == nil) != tc.want {
			t.Fatalf("%s: ok=%v err=%v", tc.name, ok, e)
		}
	}
}
func TestDSSUpdateWithUndecodableFilters(t *testing.T) {
	for _, tc := range []struct {
		name, filter string
		change       bool
	}{
		{"ascii85", "[/ASCII85Decode /FlateDecode]", false},
		{"jpeg", "/DCTDecode", false},
		{"jpeg changed", "/DCTDecode", true},
	} {
		var b bytes.Buffer
		b.WriteString("%PDF-1.4\n")
		raw := "opaque-encoded-bytes"
		objects := []string{
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im1 4 0 R >> >> >>",
			fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /Filter %s /Length %d >>\nstream\n%s\nendstream", tc.filter, len(raw), raw),
		}
		var offsets []int
		for i, s := range objects {
			offsets = append(offsets, b.Len())
			fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, s)
		}
		xref := b.Len()
		fmt.Fprintf(&b, "xref\n0 5\n0000000000 65535 f \n")
		for _, o := range offsets {
			fmt.Fprintf(&b, "%010d 00000 n \n", o)
		}
		fmt.Fprintf(&b, "trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xref)
		signed := int64(b.Len())
		root := b.Len()
		b.WriteString("1 0 obj\n<< /Type /Catalog /Pages 2 0 R /DSS 5 0 R >>\nendobj\n")
		image := 0
		if tc.change {
			image = b.Len()
			changed := "OPAQUE-encoded-bytes"
			fmt.Fprintf(&b, "4 0 obj\n<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /Filter %s /Length %d >>\nstream\n%s\nendstream\nendobj\n", tc.filter, len(changed), changed)
		}
		dss := b.Len()
		b.WriteString("5 0 obj\n<< /Certs [] >>\nendobj\n")
		xref2 := b.Len()
		if tc.change {
			fmt.Fprintf(&b, "xref\n1 1\n%010d 00000 n \n4 2\n%010d 00000 n \n%010d 00000 n \n", root, image, dss)
		} else {
			fmt.Fprintf(&b, "xref\n1 1\n%010d 00000 n \n5 1\n%010d 00000 n \n", root, dss)
		}
		fmt.Fprintf(&b, "trailer\n<< /Size 6 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", xref, xref2)
		ok, e := dssOnlyUpdate(b.Bytes(), signed)
		if (ok && e == nil) == tc.change {
			t.Fatalf("%s: ok=%v err=%v", tc.name, ok, e)
		}
	}
}
func TestDSSUpdateDefaultsNeedSafeWidgets(t *testing.T) {
	const withAP = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [225 448 405 503] /F 132 /P 3 0 R /AP << /N 7 0 R >> >>"
	const invisibleFlag = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [225 448 405 503] /F 1 /P 3 0 R >>"
	const statesNoAS = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [225 448 405 503] /F 4 /P 3 0 R /AP << /N << /On 7 0 R >> >> >>"
	const pageText = "<< /Type /Annot /Subtype /Widget /FT /Tx /T (Amount) /V (100 EUR) /Rect [50 50 200 70] /P 3 0 R >>"
	for _, tc := range []struct {
		name, widget, extra, acro string
		pageOnly                  bool
	}{
		{"text widget only in page annots", withAP, pageText, "", true},
		{"invisible flag does not hide", invisibleFlag, "", "", false},
		{"state appearances without AS", statesNoAS, "", "", false},
		{"need appearances", withAP, "", " /NeedAppearances true", false},
	} {
		data, signed := visibleSignedPDFWith(tc.widget, tc.extra, tc.pageOnly, tc.acro)
		if ok, e := dssOnlyUpdate(data, signed); ok && e == nil {
			t.Fatalf("%s: DA/DR change accepted", tc.name)
		}
	}
}
