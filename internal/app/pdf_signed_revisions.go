package app

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"strconv"

	"github.com/digitorus/pdf"
)

// Changes between a signed revision and a later signed one. A later signer
// may add its own signature (field, widget, filled empty field), validation
// data, XMP metadata and version entries; nothing else may change. This is
// stricter than DocMDP P=2/P=3, which would also allow form filling or
// annotations: such changes are reported, not silently accepted.

type laterRole int

const (
	roleValue laterRole = iota
	roleRoot
	roleAcroForm
	roleFields
	roleAnnots
)

type laterCompare struct {
	// later holds the signature dictionaries of the later valid signatures.
	later         map[string]bool
	allowDefaults bool
	roots         [2]pdf.Value
	visited       map[string]bool
	budget        int
}

// signatureKey names a signature dictionary across revisions.
func signatureKey(id uint32, gen uint16) string { return fmt.Sprintf("%d %d", id, gen) }

// changesBetween returns nil when the revision ending at laterEnd differs
// from the one ending at signedEnd only by what later is allowed to add; an
// error naming the first change otherwise.
func changesBetween(data []byte, signedEnd, laterEnd int64, later map[string]bool) (err error) {
	defer func() {
		if recover() != nil {
			err = fail(5, "pdf_revision", "revisioni PDF non confrontabili")
		}
	}()
	a, e := pdf.NewReader(bytes.NewReader(data[:signedEnd]), signedEnd)
	if e != nil {
		return fail(5, "pdf_revision", "revisione firmata non leggibile")
	}
	b, e := pdf.NewReader(bytes.NewReader(data[:laterEnd]), laterEnd)
	if e != nil {
		return fail(5, "pdf_revision", "revisione successiva non leggibile")
	}
	rootA, rootB := a.Trailer().Key("Root"), b.Trailer().Key("Root")
	c := &laterCompare{later: later, roots: [2]pdf.Value{rootA, rootB}, visited: map[string]bool{}, budget: 1_000_000}
	c.allowDefaults = defaultsCannotRender(rootA.Key("AcroForm"), rootA) && defaultsCannotRender(rootB.Key("AcroForm"), rootB)
	return c.equal(rootA, rootB, "Root", true, roleRoot, 0)
}

func changed(path string) error {
	return fail(5, "pdf_revision", "modifica dopo la firma: "+path)
}

func (c *laterCompare) equal(a, b pdf.Value, path string, indirect bool, role laterRole, depth int) error {
	c.budget--
	// Linked structures such as bookmark chains (/Next) are deep; the
	// object budget, not the depth, bounds the work.
	if c.budget < 0 || depth > 10_000 {
		return fail(5, "pdf_revision", "limite confronto revisioni superato")
	}
	if indirect && a.GetPtr() == c.roots[0].GetPtr() && b.GetPtr() == c.roots[1].GetPtr() {
		role = roleRoot
	}
	if numeric(a) && numeric(b) {
		if a.Kind() == pdf.Integer && b.Kind() == pdf.Integer {
			if a.Int64() != b.Int64() {
				return changed(path)
			}
			return nil
		}
		// Writers round decimals differently: a thousandth is not a change.
		if math.Abs(a.Float64()-b.Float64()) >= 1e-3 {
			return changed(path)
		}
		return nil
	}
	if a.Kind() != b.Kind() {
		return changed(path)
	}
	if indirect && (a.Kind() == pdf.Dict || a.Kind() == pdf.Array || a.Kind() == pdf.Stream) {
		key := fmt.Sprintf("%v|%v|%d", a.GetPtr(), b.GetPtr(), role)
		if c.visited[key] {
			return nil
		}
		c.visited[key] = true
	}
	switch a.Kind() {
	case pdf.Dict, pdf.Stream:
		if e := c.dict(a, b, path, role, depth); e != nil {
			return e
		}
		if a.Kind() == pdf.Stream {
			av, e := io.ReadAll(io.LimitReader(a.RawReader(), 20_000_001))
			if e != nil {
				return e
			}
			bv, e := io.ReadAll(io.LimitReader(b.RawReader(), 20_000_001))
			if e != nil {
				return e
			}
			if len(av) > 20_000_000 || len(bv) > 20_000_000 {
				return fail(5, "pdf_revision", "stream PDF troppo grande")
			}
			if !bytes.Equal(av, bv) {
				return changed(path)
			}
		}
		return nil
	case pdf.Array:
		if role == roleFields || role == roleAnnots {
			return c.growing(a, b, path, role, depth)
		}
		if a.Len() != b.Len() {
			return changed(path)
		}
		for i := 0; i < a.Len(); i++ {
			if e := c.equal(a.Index(i), b.Index(i), path+"["+strconv.Itoa(i)+"]", a.IndexIsRef(i) && b.IndexIsRef(i), roleValue, depth+1); e != nil {
				return e
			}
		}
		return nil
	case pdf.String:
		if a.RawString() != b.RawString() {
			return changed(path)
		}
		return nil
	default:
		if a.String() != b.String() {
			return changed(path)
		}
		return nil
	}
}

func numeric(v pdf.Value) bool { return v.Kind() == pdf.Integer || v.Kind() == pdf.Real }

func (c *laterCompare) dict(a, b pdf.Value, path string, role laterRole, depth int) error {
	skip := map[string]bool{}
	child := map[string]laterRole{}
	switch role {
	case roleRoot:
		for _, k := range []string{"DSS", "Extensions", "Version", "Metadata"} {
			skip[k] = true
		}
		child["AcroForm"] = roleAcroForm
	case roleAcroForm:
		skip["SigFlags"] = true
		if c.allowDefaults {
			skip["DA"], skip["DR"] = true, true
		}
		child["Fields"] = roleFields
	}
	page := a.Key("Type").Name() == "Page"
	if page {
		child["Annots"] = roleAnnots
	}
	isField := !page && a.Key("Type").Name() != "Pages" && (!a.Key("FT").IsNull() || !a.Key("T").IsNull() || a.Key("Subtype").Name() == "Widget")
	if isField {
		if c.filledLater(a, b) {
			skip["V"], skip["AP"], skip["AS"] = true, true, true
			// The signer may make the field it signs read only (Ff bit 1).
			if a.Key("Ff").Int64()&^1 == b.Key("Ff").Int64()&^1 && (a.Key("Ff").IsNull() || a.Key("Ff").Kind() == pdf.Integer) && (b.Key("Ff").IsNull() || b.Key("Ff").Kind() == pdf.Integer) {
				skip["Ff"] = true
			}
		}
		child["Kids"] = roleFields
	}
	inB := map[string]bool{}
	for _, k := range b.Keys() {
		inB[k] = true
	}
	inA := map[string]bool{}
	for _, k := range a.Keys() {
		inA[k] = true
		if skip[k] {
			continue
		}
		if !inB[k] {
			return changed(path + "." + k + " rimosso")
		}
		if e := c.equal(a.Key(k), b.Key(k), path+"."+k, a.KeyIsRef(k) && b.KeyIsRef(k), child[k], depth+1); e != nil {
			return e
		}
	}
	for _, k := range b.Keys() {
		if skip[k] || inA[k] {
			continue
		}
		// A page without annotations gains the later signature's widget.
		if page && k == "Annots" {
			if e := c.growing(pdf.Value{}, b.Key(k), path+"."+k, roleAnnots, depth+1); e != nil {
				return e
			}
			continue
		}
		return changed(path + "." + k + " aggiunto")
	}
	return nil
}

// growing compares a Fields, Kids or Annots array of the signed revision
// with the later one, which may also hold acceptable new signature fields.
func (c *laterCompare) growing(a, b pdf.Value, path string, role laterRole, depth int) error {
	if b.Kind() != pdf.Array || a.Kind() != pdf.Array && a.Kind() != pdf.Null {
		return changed(path)
	}
	i := 0
	for j := 0; j < b.Len(); j++ {
		item := path + "[" + strconv.Itoa(j) + "]"
		if i < a.Len() && sameReference(a, i, b, j) {
			if e := c.equal(a.Index(i), b.Index(j), item, a.IndexIsRef(i) && b.IndexIsRef(j), roleValue, depth+1); e != nil {
				return e
			}
			i++
			continue
		}
		if c.acceptableNew(b.Index(j), role == roleAnnots) {
			continue
		}
		if i < a.Len() {
			if e := c.equal(a.Index(i), b.Index(j), item, a.IndexIsRef(i) && b.IndexIsRef(j), roleValue, depth+1); e != nil {
				return e
			}
			i++
			continue
		}
		return changed(item + " aggiunto")
	}
	if i < a.Len() {
		return changed(path + "[" + strconv.Itoa(i) + "] rimosso")
	}
	return nil
}

func sameReference(a pdf.Value, i int, b pdf.Value, j int) bool {
	ai, ag, aok := a.IndexRef(i)
	bi, bg, bok := b.IndexRef(j)
	return aok == bok && (!aok || ai == bi && ag == bg)
}

// acceptableNew: a new signature field or widget, filled by a later valid
// signature or drawing nothing.
func (c *laterCompare) acceptableNew(v pdf.Value, widget bool) bool {
	return c.acceptableField(v, widget, 0)
}

func (c *laterCompare) acceptableField(v pdf.Value, widget bool, depth int) bool {
	if v.Kind() != pdf.Dict || depth > 32 {
		return false
	}
	// A new group field (no type, no value) holding only acceptable new
	// signature fields, such as "Group.Second".
	if kids := v.Key("Kids"); !widget && kids.Len() > 0 && v.Key("FT").IsNull() && v.Key("V").IsNull() && v.Key("Subtype").IsNull() {
		for _, k := range v.Keys() {
			if k != "Kids" && k != "T" && k != "Parent" && k != "TU" && k != "TM" {
				return false
			}
		}
		for i := 0; i < kids.Len(); i++ {
			if !c.acceptableField(kids.Index(i), false, depth+1) {
				return false
			}
		}
		return true
	}
	if widget && v.Key("Subtype").Name() != "Widget" || inheritedFieldType(v) != "Sig" {
		return false
	}
	if id, gen, ok := inheritedRef(v, "V"); ok && c.later[signatureKey(id, gen)] {
		return true
	}
	return drawsNothingAll(v, 0)
}

// filledLater: a signature field empty when signed, filled by a later valid
// signature.
func (c *laterCompare) filledLater(a, b pdf.Value) bool {
	if inheritedFieldType(a) != "Sig" || !inheritedValue(a, "V").IsNull() {
		return false
	}
	id, gen, ok := inheritedRef(b, "V")
	return ok && c.later[signatureKey(id, gen)]
}

func inheritedValue(v pdf.Value, key string) pdf.Value {
	for depth := 0; depth < 32 && v.Kind() == pdf.Dict; depth++ {
		if !v.Key(key).IsNull() {
			return v.Key(key)
		}
		v = v.Key("Parent")
	}
	return pdf.Value{}
}

func inheritedRef(v pdf.Value, key string) (uint32, uint16, bool) {
	for depth := 0; depth < 32 && v.Kind() == pdf.Dict; depth++ {
		if id, gen, ok := v.KeyRef(key); ok {
			return id, gen, true
		}
		if !v.Key(key).IsNull() {
			return 0, 0, false
		}
		v = v.Key("Parent")
	}
	return 0, 0, false
}

// drawsNothingAll: every widget of the field is hidden or has an empty
// rectangle.
func drawsNothingAll(v pdf.Value, depth int) bool {
	if depth > 32 {
		return false
	}
	if kids := v.Key("Kids"); kids.Len() > 0 {
		for i := 0; i < kids.Len(); i++ {
			if !drawsNothingAll(kids.Index(i), depth+1) {
				return false
			}
		}
		return true
	}
	if v.Key("F").Int64()&(2|32) != 0 {
		return true
	}
	rect := v.Key("Rect")
	return rect.Len() == 4 && (rect.Index(2).Float64() == rect.Index(0).Float64() || rect.Index(3).Float64() == rect.Index(1).Float64())
}

// docMDPPermission returns the DocMDP P (1..3) of a certification signature,
// 0 for an ordinary signature, or an error when a DocMDP reference is
// malformed (invalid /TransformParams, out-of-range /P, /Data not pointing at
// the catalog, or multiple DocMDP references in one signature).
// ISO 32000-1 Table 254 allows 1, 2, 3, defaulting to 2 only when /P is absent.
func docMDPPermission(sig pdf.Value, rootID uint32, rootGen uint16) (int, error) {
	refs := sig.Key("Reference")
	found := 0
	perm := 0
	for i := 0; i < refs.Len(); i++ {
		r := refs.Index(i)
		if r.Key("TransformMethod").Name() != "DocMDP" {
			continue
		}
		found++
		if found > 1 {
			return 0, fail(5, "doc_mdp", "riferimenti DocMDP multipli nella stessa firma")
		}
		if r.KeyIsRef("Data") || !r.Key("Data").IsNull() {
			id, gen, ok := r.KeyRef("Data")
			if !ok || id != rootID || gen != rootGen {
				return 0, fail(5, "doc_mdp", "riferimento DocMDP /Data non punta al catalogo")
			}
		}
		tp := r.Key("TransformParams")
		if tp.IsNull() {
			perm = 2
			continue
		}
		if tp.Kind() != pdf.Dict {
			return 0, fail(5, "doc_mdp", "parametro DocMDP /TransformParams non valido")
		}
		if v := tp.Key("V"); !v.IsNull() && v.Name() != "1.2" {
			return 0, fail(5, "doc_mdp", "versione DocMDP /V non supportata")
		}
		p := tp.Key("P")
		if p.IsNull() {
			perm = 2
			continue
		}
		if p.Kind() != pdf.Integer {
			return 0, fail(5, "doc_mdp", "parametro DocMDP /P non valido")
		}
		v := p.Int64()
		if v < 1 || v > 3 {
			return 0, fail(5, "doc_mdp", "parametro DocMDP /P fuori intervallo (ammessi 1, 2 o 3)")
		}
		perm = int(v)
	}
	return perm, nil
}
