package app

import (
	"bytes"
	"fmt"
	"io"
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
	for _, x := range r.Xref() {
		v := r.Resolve(x.Ptr(), x.Ptr())
		if !v.Key("Lock").IsNull() || v.Key("Type").Name() == "Sig" && v.Key("Reference").Len() > 0 {
			return fail(8, "pdf_permissions", "PDF con vincoli di firma: analisi DocMDP/FieldMDP completa non implementata")
		}
	}
	return nil
}

// Permit a very narrow unsigned update: the complete reachable document graph
// and Info dictionary must be semantically identical, excluding only root DSS.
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
		return false, nil
	}
	current, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return false, nil
	}
	if current.Trailer().Key("Root").Key("DSS").IsNull() {
		return false, nil
	}
	visited := map[string]bool{}
	budget := 100_000
	same := func(key string, skipDSS bool) (bool, error) {
		indirect := old.Trailer().KeyIsRef(key) && current.Trailer().KeyIsRef(key)
		return pdfEqual(old.Trailer().Key(key), current.Trailer().Key(key), key, skipDSS, indirect, visited, &budget, 0)
	}
	ok, e := same("Root", true)
	if e != nil || !ok {
		return false, e
	}
	return same("Info", false)
}
func pdfEqual(a, b pdf.Value, path string, skipDSS, indirect bool, visited map[string]bool, budget *int, depth int) (bool, error) {
	*budget = *budget - 1
	if *budget < 0 || depth > 64 {
		return false, fail(5, "pdf_revision", "limite confronto revisioni superato")
	}
	if a.Kind() != b.Kind() {
		return false, fail(5, "pdf_revision", "struttura PDF differente: "+path)
	}
	// Only pairs of indirect objects are memoized: they are compared once,
	// which also stops cycles. Inline values are compared in full at every
	// occurrence; they are bounded by the size of their containing object.
	if indirect && (a.Kind() == pdf.Dict || a.Kind() == pdf.Array || a.Kind() == pdf.Stream) {
		key := fmt.Sprintf("%v|%v|%t|%t", a.GetPtr(), b.GetPtr(), skipDSS, path == "Root.AcroForm")
		if visited[key] {
			return true, nil
		}
		visited[key] = true
	}
	switch a.Kind() {
	case pdf.Dict, pdf.Stream:
		filterKeys := func(v pdf.Value) []string {
			var keys []string
			for _, k := range v.Keys() {
				if path == "Root.AcroForm" && (k == "DA" || k == "DR") && signatureOnlyFields(a.Key("Fields"), "", 0) && signatureOnlyFields(b.Key("Fields"), "", 0) {
					continue
				}
				if skipDSS && k == "DSS" {
					continue
				}
				keys = append(keys, k)
			}
			return keys
		}
		ak, bk := filterKeys(a), filterKeys(b)
		if strings.Join(ak, "\x00") != strings.Join(bk, "\x00") {
			return false, fail(5, "pdf_revision", "struttura PDF differente: "+path)
		}
		for _, k := range ak {
			ok, e := pdfEqual(a.Key(k), b.Key(k), path+"."+k, false, a.KeyIsRef(k) && b.KeyIsRef(k), visited, budget, depth+1)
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
			return bytes.Equal(av, bv), nil
		}
		return true, nil
	case pdf.Array:
		if a.Len() != b.Len() {
			return false, fail(5, "pdf_revision", "struttura PDF differente: "+path)
		}
		for i := 0; i < a.Len(); i++ {
			ok, e := pdfEqual(a.Index(i), b.Index(i), path, false, a.IndexIsRef(i) && b.IndexIsRef(i), visited, budget, depth+1)
			if e != nil || !ok {
				return false, e
			}
		}
		return true, nil
	case pdf.String:
		return a.RawString() == b.RawString(), nil
	default:
		return a.String() == b.String(), nil
	}
}

// signatureOnlyFields reports whether every form field is a signature field
// and every visible one carries its own appearance stream. Default DA/DR then
// cannot change how anything is drawn: they only serve fields whose
// appearance a viewer would have to generate.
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
		rect := v.Key("Rect")
		flags := v.Key("F").Int64()
		if flags&3 != 0 {
			continue
		}
		if rect.Len() != 4 {
			return false
		}
		zero := rect.Index(2).Float64() == rect.Index(0).Float64() || rect.Index(3).Float64() == rect.Index(1).Float64()
		if !zero && v.Key("AP").Key("N").IsNull() {
			return false
		}
	}
	return true
}
