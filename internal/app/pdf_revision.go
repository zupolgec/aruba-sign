package app

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/digitorus/pdf"
)

// General MDP permission validation is not implemented: decline modifications
// of certified or locked PDFs before acquiring personal signing credentials.
func pdfModificationAllowed(data []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = fail(8, "pdf_permissions", "permessi PDF non analizzabili")
		}
	}()
	r, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return fail(2, "pdf", "PDF non leggibile")
	}
	if !r.Trailer().Key("Encrypt").IsNull() || !r.Trailer().Key("Root").Key("Perms").IsNull() {
		return fail(8, "pdf_permissions", "modifica di PDF cifrati o certificati non supportata")
	}
	// Reserve one slot for the new signature field so signing never exceeds
	// signatureValues's limit and gets rejected after Aruba has signed.
	if _, _, e := signatureValuesLimit(r, maxSignatureFieldNodes-1); e != nil {
		return fail(2, "pdf", "modulo PDF con troppi campi o struttura troppo profonda")
	}
	for _, x := range r.Xref() {
		v := r.Resolve(x.Ptr(), x.Ptr())
		if !v.Key("Lock").IsNull() || v.Key("Type").Name() == "Sig" && v.Key("Reference").Len() > 0 {
			return fail(8, "pdf_permissions", "PDF con vincoli di firma: analisi DocMDP/FieldMDP completa non implementata")
		}
	}
	return nil
}

// Permit a very narrow unsigned update: the complete reachable document graph
// and Info dictionary must be semantically identical, excluding only root DSS
// and a refreshed Info ModDate.
// This is deliberately not a general DocMDP/FieldMDP validator.
func dssOnlyUpdate(data []byte, signedEnd int64) (equal bool, err error) {
	defer func() {
		if recover() != nil {
			equal = false
			err = fail(5, "pdf_revision", "revisione PDF non confrontabile")
		}
	}()
	if signedEnd <= 0 || signedEnd >= int64(len(data)) {
		return false, nil
	}
	old, e := pdf.NewReader(bytes.NewReader(data[:signedEnd]), signedEnd)
	if e != nil {
		return false, fail(5, "pdf_revision", "revisione firmata non leggibile")
	}
	current, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return false, fail(5, "pdf_revision", "revisione finale non leggibile")
	}
	if current.Trailer().Key("Root").Key("DSS").IsNull() {
		return false, fail(5, "pdf_revision", "revisione finale senza DSS")
	}
	oldRoot, currentRoot := old.Trailer().Key("Root"), current.Trailer().Key("Root")
	c := &revisionCompare{visited: map[string]bool{}, budget: 100_000, roots: [2]pdf.Value{oldRoot, currentRoot}}
	c.allowDefaults = defaultsCannotRender(oldRoot.Key("AcroForm"), oldRoot) && defaultsCannotRender(currentRoot.Key("AcroForm"), currentRoot)
	same := func(key string) (bool, error) {
		indirect := old.Trailer().KeyIsRef(key) && current.Trailer().KeyIsRef(key)
		return c.equal(old.Trailer().Key(key), current.Trailer().Key(key), key, indirect, 0)
	}
	ok, e := same("Root")
	if e != nil || !ok {
		return false, e
	}
	if arubaInfoCollision(old, current, c.allowDefaults) {
		return true, nil
	}
	// A DSS revision may create /Info just to hold the modification date.
	if oldInfo, info := old.Trailer().Key("Info"), current.Trailer().Key("Info"); oldInfo.IsNull() && info.Kind() == pdf.Dict {
		keys := info.Keys()
		return len(keys) == 1 && keys[0] == "ModDate" && info.Key("ModDate").Kind() == pdf.String, nil
	}
	return same("Info")
}

type revisionCompare struct {
	allowDefaults bool
	visited       map[string]bool
	budget        int
	// The catalogs of the two revisions: wherever the pair is reached (the
	// trailer, or a certification signature's /Reference /Data), only its
	// DSS may differ.
	roots [2]pdf.Value
}

// arubaInfoCollision recognises a numbering defect in Aruba output: the signed
// revision points /Info at an object it never writes, and the DSS revision
// reuses that number for the AcroForm /DR dictionary. The signed revision then
// has no metadata, and the final /Info is the default-resources dictionary,
// already accepted above only when it cannot change what is drawn: no
// document metadata is introduced after the signature.
func arubaInfoCollision(old, current *pdf.Reader, allowDefaults bool) bool {
	// The exact shape seen: the signed /Info is object number /Size of the
	// signed revision (never written), and the final /Info and /DR are that
	// same reference.
	oldID, oldGen, ok := old.Trailer().KeyRef("Info")
	if !allowDefaults || !ok || !old.Trailer().Key("Info").IsNull() || int64(oldID) != old.Trailer().Key("Size").Int64() {
		return false
	}
	acroForm := current.Trailer().Key("Root").Key("AcroForm")
	info := current.Trailer().Key("Info")
	infoID, infoGen, ok1 := current.Trailer().KeyRef("Info")
	drID, drGen, ok2 := acroForm.KeyRef("DR")
	if !ok1 || !ok2 || infoID != oldID || infoGen != oldGen || drID != oldID || drGen != oldGen || info.Kind() != pdf.Dict {
		return false
	}
	// Only resource keys: nothing a viewer could show as Title or Author.
	for _, k := range info.Keys() {
		switch k {
		case "Font", "Encoding", "ColorSpace", "ExtGState", "Pattern", "Shading", "XObject", "ProcSet", "Properties":
		default:
			return false
		}
	}
	return true
}
func (c *revisionCompare) equal(a, b pdf.Value, path string, indirect bool, depth int) (bool, error) {
	c.budget--
	// Linked structures such as bookmark chains (/Next) are deep; the
	// object budget, not the depth, bounds the work.
	if c.budget < 0 || depth > 10_000 {
		return false, fail(5, "pdf_revision", "limite confronto revisioni superato")
	}
	if a.Kind() != b.Kind() {
		return false, fail(5, "pdf_revision", "struttura PDF differente: "+path)
	}
	// Only pairs of indirect objects are memoized: they are compared once,
	// which also stops cycles. Inline values are compared in full at every
	// occurrence; they are bounded by the size of their containing object.
	skipDSS := path == "Root" && depth == 0 || indirect && a.GetPtr() == c.roots[0].GetPtr() && b.GetPtr() == c.roots[1].GetPtr()
	if indirect && (a.Kind() == pdf.Dict || a.Kind() == pdf.Array || a.Kind() == pdf.Stream) {
		key := fmt.Sprintf("%v|%v|%t", a.GetPtr(), b.GetPtr(), path == "Root.AcroForm")
		if c.visited[key] {
			return true, nil
		}
		c.visited[key] = true
	}
	switch a.Kind() {
	case pdf.Dict, pdf.Stream:
		filterKeys := func(v pdf.Value) []string {
			var keys []string
			for _, k := range v.Keys() {
				if path == "Root.AcroForm" && (k == "DA" || k == "DR") && c.allowDefaults {
					continue
				}
				if skipDSS && k == "DSS" {
					continue
				}
				// Saving validation data refreshes the modification date.
				if path == "Info" && k == "ModDate" && v.Key(k).Kind() == pdf.String {
					continue
				}
				keys = append(keys, k)
			}
			return keys
		}
		ak, bk := filterKeys(a), filterKeys(b)
		if strings.Join(ak, "\x00") != strings.Join(bk, "\x00") {
			return false, fail(5, "pdf_revision", "struttura PDF differente: "+path+keyChanges(ak, bk))
		}
		for _, k := range ak {
			ok, e := c.equal(a.Key(k), b.Key(k), path+"."+k, a.KeyIsRef(k) && b.KeyIsRef(k), depth+1)
			if e != nil || !ok {
				return false, e
			}
		}
		if a.Kind() == pdf.Stream {
			// Raw bytes with identical Filter and DecodeParms: any filter works
			// and a re-encoded stream is not accepted as unchanged.
			av, e := io.ReadAll(io.LimitReader(a.RawReader(), 20_000_001))
			if e != nil {
				return false, e
			}
			bv, e := io.ReadAll(io.LimitReader(b.RawReader(), 20_000_001))
			if e != nil {
				return false, e
			}
			if len(av) > 20_000_000 || len(bv) > 20_000_000 {
				return false, fail(5, "pdf_revision", "stream PDF troppo grande")
			}
			if !bytes.Equal(av, bv) {
				return false, fail(5, "pdf_revision", "stream PDF differente: "+path)
			}
			return true, nil
		}
		return true, nil
	case pdf.Array:
		if a.Len() != b.Len() {
			return false, fail(5, "pdf_revision", "struttura PDF differente: "+path)
		}
		for i := 0; i < a.Len(); i++ {
			ok, e := c.equal(a.Index(i), b.Index(i), path+"["+strconv.Itoa(i)+"]", a.IndexIsRef(i) && b.IndexIsRef(i), depth+1)
			if e != nil || !ok {
				return false, e
			}
		}
		return true, nil
	case pdf.String:
		if a.RawString() != b.RawString() {
			return false, fail(5, "pdf_revision", "valore PDF differente: "+path)
		}
		return true, nil
	default:
		if a.String() != b.String() {
			return false, fail(5, "pdf_revision", "valore PDF differente: "+path)
		}
		return true, nil
	}
}

// keyChanges names the keys added (+) and removed (-) by the later revision.
// Only names are reported: values may hold document content.
func keyChanges(before, after []string) string {
	// Both lists are sorted: one merge pass, at most ten names reported.
	var changes []string
	i, j := 0, 0
	for (i < len(before) || j < len(after)) && len(changes) < 10 {
		switch {
		case j == len(after) || i < len(before) && before[i] < after[j]:
			changes = append(changes, "-"+before[i])
			i++
		case i == len(before) || after[j] < before[i]:
			changes = append(changes, "+"+after[j])
			j++
		default:
			i, j = i+1, j+1
		}
	}
	return ": " + strings.Join(changes, " ")
}

// defaultsCannotRender reports whether AcroForm default DA/DR cannot change
// what is drawn: no NeedAppearances, every form field is a signature field,
// and every widget on every page is a signature widget that is hidden, has an
// empty rectangle, or carries its own appearance stream.
func defaultsCannotRender(acroForm, root pdf.Value) bool {
	if acroForm.Key("NeedAppearances").Bool() {
		return false
	}
	return signatureOnlyFields(acroForm.Key("Fields"), "", 0) && signatureOnlyWidgets(root.Key("Pages"), 0, new(int))
}

func signatureOnlyFields(fields pdf.Value, inherited string, depth int) bool {
	if depth > 32 {
		return false
	}
	for i := 0; i < fields.Len(); i++ {
		v := fields.Index(i)
		ft := v.Key("FT").Name()
		if ft == "" {
			ft = inherited
		}
		if ft != "Sig" {
			return false
		}
		kids := v.Key("Kids")
		if kids.Len() > 0 {
			if !signatureOnlyFields(kids, ft, depth+1) {
				return false
			}
			continue
		}
		if !widgetDrawsItself(v) {
			return false
		}
	}
	return true
}

func signatureOnlyWidgets(node pdf.Value, depth int, visited *int) bool {
	*visited++
	if depth > 32 || *visited > 200_000 {
		return false
	}
	if kids := node.Key("Kids"); node.Key("Type").Name() == "Pages" {
		for i := 0; i < kids.Len(); i++ {
			if !signatureOnlyWidgets(kids.Index(i), depth+1, visited) {
				return false
			}
		}
		return true
	}
	annots := node.Key("Annots")
	for i := 0; i < annots.Len(); i++ {
		w := annots.Index(i)
		if w.Key("Subtype").Name() != "Widget" {
			continue
		}
		if inheritedFieldType(w) != "Sig" || !widgetDrawsItself(w) {
			return false
		}
	}
	return true
}

func inheritedFieldType(v pdf.Value) string {
	for depth := 0; depth < 32 && !v.IsNull(); depth++ {
		if ft := v.Key("FT").Name(); ft != "" {
			return ft
		}
		v = v.Key("Parent")
	}
	return ""
}

// widgetDrawsItself: Hidden (2) or NoView (32) widgets and empty rectangles
// draw nothing; otherwise the normal appearance must be a stream, or a state
// dictionary whose selected /AS state is a stream.
func widgetDrawsItself(v pdf.Value) bool {
	if v.Key("F").Int64()&(2|32) != 0 {
		return true
	}
	rect := v.Key("Rect")
	if rect.Len() != 4 {
		return false
	}
	if rect.Index(2).Float64() == rect.Index(0).Float64() || rect.Index(3).Float64() == rect.Index(1).Float64() {
		return true
	}
	n := v.Key("AP").Key("N")
	if n.Kind() == pdf.Stream {
		return true
	}
	state := v.Key("AS").Name()
	return n.Kind() == pdf.Dict && state != "" && n.Key(state).Kind() == pdf.Stream
}
