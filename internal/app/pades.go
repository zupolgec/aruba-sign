package app

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	_ "image/png"
	"io"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
)

// PAdES is assembled locally: the incremental update (signature field,
// widget, visible appearance, ByteRange) is written here and the remote
// service only signs the SHA-256 digest of the covered bytes. The original
// file is never rewritten, and document metadata such as /Info is kept.

// padesReserve is the space for the DER CMS (signature, certificate,
// signature timestamp); the hex placeholder is twice as long.
const padesReserve = 32768

type padesPrepared struct {
	data                       []byte
	contentsStart, contentsEnd int
	digest                     []byte
}

type pdfUpdate struct {
	buf     bytes.Buffer
	next    uint32
	offsets map[uint32]int
	gens    map[uint32]uint16
	// flatten draws images opaque on white: PDF/A-1 forbids soft masks.
	flatten bool
}

func (w *pdfUpdate) alloc() uint32 {
	id := w.next
	w.next++
	return id
}

func (w *pdfUpdate) object(id uint32, gen uint16, body []byte) {
	if id == 0 {
		panic("PDF object 0")
	}
	w.offsets[id] = w.buf.Len()
	w.gens[id] = gen
	fmt.Fprintf(&w.buf, "%d %d obj\n", id, gen)
	w.buf.Write(body)
	w.buf.WriteString("\nendobj\n")
}

func (w *pdfUpdate) stream(id uint32, dict string, data []byte) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "<< %s /Length %d >>\nstream\n", dict, len(data))
	b.Write(data)
	b.WriteString("\nendstream")
	w.object(id, 0, b.Bytes())
}

// preparePAdES appends the signature revision with an empty /Contents and
// returns the digest the signer must sign. docMDP is 0 for an approval
// signature, or 1..3 for a DocMDP certification signature.
func preparePAdES(input []byte, a *Appearance, signer string, at time.Time, docMDP int) (p padesPrepared, err error) {
	defer func() {
		if recover() != nil {
			err = fail(2, "pdf", "struttura PDF non gestibile per la firma")
		}
	}()
	if docMDP < 0 || docMDP > 3 {
		return p, fail(2, "certify", "valore non valido per --certify: usare 1 (nessuna modifica), 2 (moduli e firme) oppure 3 (moduli, firme e commenti)")
	}
	r, e := pdf.NewReader(bytes.NewReader(input), int64(len(input)))
	if e != nil {
		return p, fail(2, "pdf", "PDF non leggibile")
	}
	trailer := r.Trailer()
	if !trailer.Key("Encrypt").IsNull() {
		return p, fail(8, "pdf_permissions", "modifica di PDF cifrati non supportata")
	}
	size := trailer.Key("Size").Int64()
	root := trailer.Key("Root")
	rootID, rootGen, rootOK := trailer.KeyRef("Root")
	if size <= 0 || size > math.MaxInt32 || !rootOK || root.Kind() != pdf.Dict {
		return p, fail(2, "pdf", "trailer PDF non valido")
	}
	if docMDP > 0 {
		if !root.Key("Perms").IsNull() {
			return p, fail(8, "pdf_permissions", "modifica di PDF cifrati o certificati non supportata")
		}
		hasSig, e := pdfHasAnySignature(r)
		if e != nil {
			return p, e
		}
		if hasSig {
			return p, fail(2, "already_signed", "PDF già firmato: una firma di certificazione può essere solo la prima firma del documento")
		}
	}
	prev, xrefStream, e := lastXref(input)
	if e != nil {
		return p, e
	}
	pageNumber := 1
	if a != nil {
		pageNumber = a.Page
	}
	pages, e := pdfPages(root)
	if e != nil {
		return p, e
	}
	if pageNumber > len(pages) {
		return p, fail(2, "appearance", "--page oltre il numero di pagine del PDF")
	}
	page := pages[pageNumber-1]
	rotation, ok := pageRotation(page)
	if !ok {
		return p, fail(2, "pdf", "rotazione della pagina non valida")
	}
	w := &pdfUpdate{next: uint32(max(size, highestObject(input)+1)), offsets: map[uint32]int{}, gens: map[uint32]uint16{}, flatten: pdfaPart(root) == 1}
	w.buf.Write(input)
	if !bytes.HasSuffix(input, []byte("\n")) && !bytes.HasSuffix(input, []byte("\r")) {
		w.buf.WriteByte('\n')
	}
	sigID, widgetID := w.alloc(), w.alloc()

	// Signature dictionary: ByteRange is patched in place once offsets are known.
	const byteRangeWidth = 48
	var sig bytes.Buffer
	sig.WriteString("<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached")
	if docMDP > 0 {
		fmt.Fprintf(&sig, " /Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P %d /V /1.2 >> /Data %d %d R >>]", docMDP, rootID, rootGen)
	}
	fmt.Fprintf(&sig, " /M %s /Name %s /ByteRange [", pdfDate(at), pdfText(signer))
	byteRangeAt := sig.Len()
	sig.WriteString(strings.Repeat(" ", byteRangeWidth))
	sig.WriteString("] /Contents <")
	contentsAt := sig.Len() - 1
	sig.WriteString(strings.Repeat("0", 2*padesReserve))
	sig.WriteString("> >>")
	objectStart := w.buf.Len() + len(fmt.Sprintf("%d 0 obj\n", sigID))
	w.object(sigID, 0, sig.Bytes())

	fieldName, e := uniqueFieldName(root.Key("AcroForm").Key("Fields"))
	if e != nil {
		return p, e
	}
	widget := fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T %s /V %d 0 R /P %s /F 132", pdfText(fieldName), sigID, ref(page))
	if a == nil {
		widget += " /Rect [0 0 0 0] >>"
	} else {
		apID, e := w.appearance(a, rotation)
		if e != nil {
			return p, e
		}
		widget += fmt.Sprintf(" /Rect [%d %d %d %d] /AP << /N %d 0 R >> >>", a.Rect[0], a.Rect[1], a.Rect[2], a.Rect[3], apID)
	}
	w.object(widgetID, 0, []byte(widget))
	widgetRef := fmt.Sprintf("%d 0 R", widgetID)

	// The page gains the widget in an Annots array of its own: an indirect
	// array may be shared with other pages, so it is never modified.
	pageID, pageGen := objID(page)
	w.object(pageID, pageGen, serializeDict(page, map[string]string{"Annots": string(appendArray(page, "Annots", widgetRef))}))

	// The form gains the field; Fields is written inline in the form, and the
	// catalog is rewritten when the form is missing or inline, or when a
	// certification signature adds /Perms.
	rootOverrides := map[string]string{}
	if docMDP > 0 {
		rootOverrides["Perms"] = fmt.Sprintf("<< /DocMDP %d 0 R >>", sigID)
	}
	acroForm := root.Key("AcroForm")
	if acroForm.Kind() != pdf.Dict {
		rootOverrides["AcroForm"] = "<< /Fields [" + widgetRef + "] /SigFlags 3 >>"
	} else {
		body := serializeDict(acroForm, map[string]string{
			"SigFlags": strconv.FormatInt(acroForm.Key("SigFlags").Int64()|3, 10),
			"Fields":   string(appendArray(acroForm, "Fields", widgetRef)),
		})
		if _, _, indirect := root.KeyRef("AcroForm"); indirect {
			id, gen := objID(acroForm)
			w.object(id, gen, body)
		} else {
			rootOverrides["AcroForm"] = string(body)
		}
	}
	if len(rootOverrides) > 0 {
		w.object(rootID, rootGen, serializeDict(root, rootOverrides))
	}
	if e := w.finish(trailer, prev, xrefStream); e != nil {
		return p, e
	}

	data := w.buf.Bytes()
	p.contentsStart = objectStart + contentsAt
	p.contentsEnd = p.contentsStart + 2*padesReserve + 2
	byteRange := fmt.Sprintf("0 %d %d %d", p.contentsStart, p.contentsEnd, len(data)-p.contentsEnd)
	copy(data[objectStart+byteRangeAt:], byteRange)
	h := sha256.New()
	h.Write(data[:p.contentsStart])
	h.Write(data[p.contentsEnd:])
	p.data, p.digest = data, h.Sum(nil)
	if e := checkPrepared(data, pageNumber, widgetID, sigID, byteRange, docMDP); e != nil {
		return p, e
	}
	return p, nil
}

// checkPrepared reads the prepared file back before anything is signed: the
// widget must be on the requested page and in the form, with this ByteRange
// and, for a certification signature, consistent /Perms and /Reference entries.
func checkPrepared(data []byte, pageNumber int, widgetID, sigID uint32, byteRange string, docMDP int) (err error) {
	bad := fail(2, "pdf", "revisione di firma preparata non coerente: nessuna firma richiesta")
	defer func() {
		if recover() != nil {
			err = bad
		}
	}()
	r, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return bad
	}
	trailer := r.Trailer()
	root := trailer.Key("Root")
	pages, e := pdfPages(root)
	if e != nil || pageNumber > len(pages) {
		return bad
	}
	has := func(arr pdf.Value) pdf.Value {
		for i := 0; i < arr.Len(); i++ {
			if id, _, ok := arr.IndexRef(i); ok && id == widgetID {
				return arr.Index(i)
			}
		}
		return pdf.Value{}
	}
	w := has(pages[pageNumber-1].Key("Annots"))
	if w.IsNull() || has(root.Key("AcroForm").Key("Fields")).IsNull() {
		return bad
	}
	sig := w.Key("V")
	br := sig.Key("ByteRange")
	var got []string
	for i := 0; i < br.Len(); i++ {
		got = append(got, strconv.FormatInt(br.Index(i).Int64(), 10))
	}
	if strings.Join(got, " ") != byteRange {
		return bad
	}
	if docMDP > 0 {
		permID, _, permOK := root.Key("Perms").KeyRef("DocMDP")
		rootID, rootGen, rootOK := trailer.KeyRef("Root")
		dataID, dataGen, dataOK := sig.Key("Reference").Index(0).KeyRef("Data")
		perm, permErr := docMDPPermission(sig, rootID, rootGen)
		if !permOK || permID != sigID || permErr != nil || perm != docMDP || !rootOK || !dataOK || dataID != rootID || dataGen != rootGen {
			return bad
		}
	}
	if _, _, e := signatureValues(r); e != nil {
		return fail(2, "pdf", "modulo PDF con troppi campi o struttura troppo profonda: nessuna firma richiesta")
	}
	return nil
}

// pdfPages lists the leaf pages by walking Kids from the page tree root,
// without relying on /Type or /Count.
func pdfPages(root pdf.Value) ([]pdf.Value, error) {
	var pages []pdf.Value
	seen := map[uint32]bool{}
	var walk func(node pdf.Value, depth int) error
	walk = func(node pdf.Value, depth int) error {
		id, _ := objID(node)
		if node.Kind() != pdf.Dict || id == 0 || seen[id] || depth > 64 || len(seen) > 100_000 {
			return fail(2, "pdf", "albero delle pagine non valido")
		}
		seen[id] = true
		kids := node.Key("Kids")
		if kids.Kind() != pdf.Array {
			pages = append(pages, node)
			return nil
		}
		for i := 0; i < kids.Len(); i++ {
			if _, _, ok := kids.IndexRef(i); !ok {
				return fail(2, "pdf", "albero delle pagine non valido")
			}
			if e := walk(kids.Index(i), depth+1); e != nil {
				return e
			}
		}
		return nil
	}
	if _, _, ok := root.KeyRef("Pages"); !ok {
		return nil, fail(2, "pdf", "albero delle pagine non valido")
	}
	if e := walk(root.Key("Pages"), 0); e != nil {
		return nil, e
	}
	if len(pages) == 0 {
		return nil, fail(2, "pdf", "PDF senza pagine")
	}
	return pages, nil
}

// highestObject is the largest object number written in the file body; a
// trailer /Size lower than that must not make new objects replace old ones.
func highestObject(data []byte) int64 {
	var highest int64
	for _, m := range objectHeader.FindAllSubmatch(data, -1) {
		if n, e := strconv.ParseInt(string(m[1]), 10, 64); e == nil && n < 10_000_000 {
			highest = max(highest, n)
		}
	}
	return highest
}

var objectHeader = regexp.MustCompile(`(?:^|[\r\n])(\d{1,8})[ \t\r\n]+\d{1,5}[ \t\r\n]+obj\b`)

// embed places the CMS returned for p.digest into /Contents. It is checked
// first: one detached signer over exactly this digest, fitting the space.
func (p padesPrepared) embed(cms []byte) ([]byte, error) {
	// The received bytes are checked as they are (signed attributes must be
	// canonical on the wire); Java services commonly answer in BER with
	// indefinite lengths, and the PDF then carries the equivalent DER.
	sd, e := parseCMS(cms)
	if e != nil {
		head := cms[:min(4, len(cms))]
		return nil, fail(5, "cms", fmt.Sprintf("firma restituita non è un CMS valido (%d byte, inizio %x)", len(cms), head))
	}
	der, _, e := normaliseBER(cms, 0, 0)
	if e != nil {
		return nil, fail(5, "cms", "firma restituita non convertibile in DER")
	}
	cms = der
	if len(cms) > padesReserve {
		return nil, fail(5, "cms", "firma restituita più grande dello spazio riservato nel PDF")
	}
	if len(sd.Signers) != 1 || len(sd.Content.Content.Bytes) != 0 {
		return nil, fail(5, "cms", "serve un CMS detached con un solo firmatario")
	}
	matched := false
	for _, a := range sd.Signers[0].Signed {
		if a.Type.Equal(pkcs7.OIDAttributeMessageDigest) {
			var md []byte
			if _, e := asn1.Unmarshal(a.Value.Bytes, &md); e == nil && bytes.Equal(md, p.digest) {
				matched = true
			}
		}
	}
	if !matched {
		return nil, fail(5, "cms", "la firma restituita non copre l'impronta inviata")
	}
	out := bytes.Clone(p.data)
	hex.Encode(out[p.contentsStart+1:], cms)
	return out, nil
}

// lastXref returns the offset of the last cross-reference section and
// whether it is a stream.
func lastXref(data []byte) (int64, bool, error) {
	at := bytes.LastIndex(data, []byte("startxref"))
	if at < 0 {
		return 0, false, fail(2, "pdf", "startxref mancante")
	}
	fields := bytes.Fields(data[at+len("startxref"):])
	if len(fields) == 0 {
		return 0, false, fail(2, "pdf", "startxref non valido")
	}
	off, e := strconv.ParseInt(string(fields[0]), 10, 64)
	if e != nil || off <= 0 || off >= int64(len(data)) {
		return 0, false, fail(2, "pdf", "startxref non valido")
	}
	return off, !bytes.HasPrefix(bytes.TrimLeft(data[off:], " \t\r\n\f\x00"), []byte("xref")), nil
}

// finish writes the cross-reference section in the same form as the
// previous one, keeping Root, Info and the first file identifier.
func (w *pdfUpdate) finish(trailer pdf.Value, prev int64, asStream bool) error {
	var extra strings.Builder
	rootID, rootGen, _ := trailer.KeyRef("Root")
	fmt.Fprintf(&extra, " /Root %d %d R", rootID, rootGen)
	if id, gen, ok := trailer.KeyRef("Info"); ok {
		fmt.Fprintf(&extra, " /Info %d %d R", id, gen)
	}
	fresh := make([]byte, 16)
	rand.Read(fresh)
	first := fresh
	if id := trailer.Key("ID"); id.Len() == 2 && id.Index(0).Kind() == pdf.String {
		first = []byte(id.Index(0).RawString())
	}
	fmt.Fprintf(&extra, " /ID [<%x> <%x>] /Prev %d", first, fresh, prev)

	var xrefID uint32
	if asStream {
		xrefID = w.alloc()
		w.offsets[xrefID] = w.buf.Len()
	}
	ids := make([]uint32, 0, len(w.offsets))
	for id := range w.offsets {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var runs [][]uint32
	for _, id := range ids {
		if n := len(runs); n > 0 && runs[n-1][len(runs[n-1])-1]+1 == id {
			runs[n-1] = append(runs[n-1], id)
		} else {
			runs = append(runs, []uint32{id})
		}
	}
	xrefAt := w.buf.Len()
	if asStream {
		var rows bytes.Buffer
		var index []string
		for _, run := range runs {
			index = append(index, fmt.Sprintf("%d %d", run[0], len(run)))
			for _, id := range run {
				row := make([]byte, 7)
				row[0] = 1
				binary.BigEndian.PutUint32(row[1:], uint32(w.offsets[id]))
				binary.BigEndian.PutUint16(row[5:], w.gens[id])
				rows.Write(row)
			}
		}
		fmt.Fprintf(&w.buf, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Index [%s]%s /Length %d >>\nstream\n", xrefID, w.next, strings.Join(index, " "), extra.String(), rows.Len())
		w.buf.Write(rows.Bytes())
		w.buf.WriteString("\nendstream\nendobj\n")
	} else {
		w.buf.WriteString("xref\n")
		for _, run := range runs {
			fmt.Fprintf(&w.buf, "%d %d\n", run[0], len(run))
			for _, id := range run {
				fmt.Fprintf(&w.buf, "%010d %05d n \n", w.offsets[id], w.gens[id])
			}
		}
		fmt.Fprintf(&w.buf, "trailer\n<< /Size %d%s >>\n", w.next, extra.String())
	}
	fmt.Fprintf(&w.buf, "startxref\n%d\n%%%%EOF\n", xrefAt)
	return nil
}

// pageRotation is the page /Rotate normalised to 0, 90, 180 or 270.
func pageRotation(page pdf.Value) (int, bool) {
	r := int(inherited(page, "Rotate").Int64() % 360)
	if r < 0 {
		r += 360
	}
	return r, r%90 == 0
}

// appearance draws the Aruba Sign app layout: the image centred in the left
// half, then from its right edge the text lines (name, local date and time,
// UTC offset) in embedded Lato, scaled to fit the rectangle. On a rotated
// page it is drawn upright for the reader and turned into page space by the
// form matrix; the rectangle stays in unrotated page coordinates.
func (w *pdfUpdate) appearance(a *Appearance, rotation int) (uint32, error) {
	rectW, rectH := float64(a.Rect[2]-a.Rect[0]), float64(a.Rect[3]-a.Rect[1])
	width, height := rectW, rectH
	if rotation == 90 || rotation == 270 {
		width, height = rectH, rectW
	}
	matrix := map[int]string{
		90:  fmt.Sprintf(" /Matrix [0 1 -1 0 %s 0]", num(rectW)),
		180: fmt.Sprintf(" /Matrix [-1 0 0 -1 %s %s]", num(rectW), num(rectH)),
		270: fmt.Sprintf(" /Matrix [0 -1 1 0 0 %s]", num(rectH)),
	}[rotation]
	font, e := latoFont()
	if e != nil {
		return 0, e
	}
	var lines [][]uint16
	used := map[uint16]rune{}
	for _, line := range strings.Split(a.Text, "\n") {
		if line == "" {
			continue
		}
		var glyphs []uint16
		for _, r := range line {
			g := font.glyph(r)
			if g == 0 {
				return 0, fail(2, "appearance", "testo della firma con caratteri non disponibili nel carattere")
			}
			glyphs = append(glyphs, g)
			used[g] = r
		}
		lines = append(lines, glyphs)
	}
	var content bytes.Buffer
	var resources []string
	textX := 2.0
	if len(a.Image) > 0 {
		side := math.Min(height, width/2)
		imgID, iw, ih, e := w.image(a.Image, side)
		if e != nil {
			return 0, e
		}
		dw, dh := side, side*float64(ih)/float64(iw)
		if ih > iw {
			dw, dh = side*float64(iw)/float64(ih), side
		}
		x, y := (width/2-dw)/2, (height-dh)/2
		fmt.Fprintf(&content, "q %s 0 0 %s %s %s cm /Im1 Do Q\n", num(dw), num(dh), num(x), num(y))
		resources = append(resources, fmt.Sprintf("/XObject << /Im1 %d 0 R >>", imgID))
		textX = (width/2-side)/2 + side + 2
	}
	if len(lines) > 0 {
		widest := 1
		for _, line := range lines {
			lineWidth := 0
			for _, g := range line {
				lineWidth += font.advance(g)
			}
			widest = max(widest, lineWidth)
		}
		size := math.Min((width-textX-2)*1000/float64(widest), height/(1.15*float64(len(lines))))
		size = math.Floor(size*100) / 100
		if size < minTextSize {
			return 0, fail(2, "appearance", "--rect troppo piccolo per il testo della firma")
		}
		fontID := w.embedFont(font, used)
		resources = append(resources, fmt.Sprintf("/Font << /F1 %d 0 R >>", fontID))
		lead := size * 1.15
		top := height - (height-lead*float64(len(lines)))/2 - 0.8*size
		fmt.Fprintf(&content, "BT 0 g /F1 %s Tf %s TL %s %s Td\n", num(size), num(lead), num(textX), num(top))
		for i, line := range lines {
			if i > 0 {
				content.WriteString("T* ")
			}
			content.WriteString("<")
			for _, g := range line {
				fmt.Fprintf(&content, "%04X", g)
			}
			content.WriteString("> Tj\n")
		}
		content.WriteString("ET\n")
	}
	id := w.alloc()
	w.stream(id, fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [0 0 %s %s]%s /Resources << %s >>", num(width), num(height), matrix, strings.Join(resources, " ")), content.Bytes())
	return id, nil
}

// minTextSize is the smallest legible text, in points.
const minTextSize = 4.0

// imageDPI is the resolution kept for the signature image: enough for print,
// and a 512 px logo in a 50 pt box shrinks to about 210 px.
const imageDPI = 300

// image embeds the picture scaled to what a box of side points can show.
// Transparency is kept as a soft mask, except in PDF/A-1 documents where it
// is flattened on white. JPEG sources stay JPEG; other images are lossless.
func (w *pdfUpdate) image(data []byte, side float64) (uint32, int, int, error) {
	cfg, format, e := image.DecodeConfig(bytes.NewReader(data))
	if e != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > maxImagePixels {
		return 0, 0, 0, fail(2, "appearance", "immagine della firma non leggibile o troppo grande")
	}
	img, _, e := image.Decode(bytes.NewReader(data))
	if e != nil {
		return 0, 0, 0, fail(2, "appearance", "immagine della firma non leggibile")
	}
	target := max(1, int(math.Ceil(side*imageDPI/72)))
	id := w.alloc()
	if format == "jpeg" && max(cfg.Width, cfg.Height) <= target && (cfg.ColorModel == color.YCbCrModel || cfg.ColorModel == color.GrayModel) {
		space := "/DeviceRGB"
		if cfg.ColorModel == color.GrayModel {
			space = "/DeviceGray"
		}
		w.stream(id, fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s /BitsPerComponent 8 /Filter /DCTDecode", cfg.Width, cfg.Height, space), data)
		return id, cfg.Width, cfg.Height, nil
	}
	scaled := shrink(img, target)
	b := scaled.Bounds()
	transparent := false
	for i := 3; i < len(scaled.Pix); i += 4 {
		transparent = transparent || scaled.Pix[i] != 255
	}
	keepAlpha := transparent && !w.flatten
	rgb := make([]byte, 0, b.Dx()*b.Dy()*3)
	alpha := make([]byte, 0, b.Dx()*b.Dy())
	for i := 0; i < len(scaled.Pix); i += 4 {
		a := uint32(scaled.Pix[i+3])
		alpha = append(alpha, uint8(a))
		for c := 0; c < 3; c++ {
			if keepAlpha {
				rgb = append(rgb, scaled.Pix[i+c])
			} else {
				rgb = append(rgb, uint8((uint32(scaled.Pix[i+c])*a+255*(255-a))/255))
			}
		}
	}
	if format == "jpeg" && !keepAlpha {
		var jpg bytes.Buffer
		opaque := image.NewRGBA(b)
		for i, j := 0, 0; i < len(rgb); i, j = i+3, j+4 {
			opaque.Pix[j], opaque.Pix[j+1], opaque.Pix[j+2], opaque.Pix[j+3] = rgb[i], rgb[i+1], rgb[i+2], 255
		}
		if e := jpeg.Encode(&jpg, opaque, &jpeg.Options{Quality: 90}); e != nil {
			return 0, 0, 0, fail(2, "appearance", "immagine della firma non convertibile")
		}
		w.stream(id, fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode", b.Dx(), b.Dy()), jpg.Bytes())
		return id, b.Dx(), b.Dy(), nil
	}
	mask := ""
	if keepAlpha {
		maskID := w.alloc()
		w.stream(maskID, fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode", b.Dx(), b.Dy()), deflate(alpha))
		mask = fmt.Sprintf(" /SMask %d 0 R", maskID)
	}
	w.stream(id, fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode%s", b.Dx(), b.Dy(), mask), deflate(rgb))
	return id, b.Dx(), b.Dy(), nil
}

// pdfaPart is the PDF/A part declared in the document XMP metadata, 0 if
// none or unreadable.
func pdfaPart(root pdf.Value) int {
	md := root.Key("Metadata")
	if md.Kind() != pdf.Stream {
		return 0
	}
	rc := md.Reader()
	defer rc.Close()
	xmp, e := io.ReadAll(io.LimitReader(rc, 4<<20))
	if e != nil {
		return 0
	}
	if m := pdfaPartPattern.FindSubmatch(xmp); m != nil {
		return int(m[1][0] - '0')
	}
	return 0
}

var pdfaPartPattern = regexp.MustCompile(`pdfaid:part(?:\s*=\s*["']|>)\s*([1-4])`)

// maxImagePixels bounds decoding work for a 1 MB image file.
const maxImagePixels = 16_000_000

// shrink scales img so its longer side is at most target pixels, averaging
// premultiplied colour over each source area; the result is non-premultiplied.
func shrink(img image.Image, target int) *image.NRGBA {
	b := img.Bounds()
	sw, sh := b.Dx(), b.Dy()
	scale := math.Min(1, float64(target)/float64(max(sw, sh)))
	dw, dh := max(1, int(math.Round(float64(sw)*scale))), max(1, int(math.Round(float64(sh)*scale)))
	out := image.NewNRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < dh; y++ {
		y0, y1 := y*sh/dh, max(y*sh/dh+1, (y+1)*sh/dh)
		for x := 0; x < dw; x++ {
			x0, x1 := x*sw/dw, max(x*sw/dw+1, (x+1)*sw/dw)
			var r, g, bl, a, n uint64
			for sy := y0; sy < y1; sy++ {
				for sx := x0; sx < x1; sx++ {
					cr, cg, cb, ca := img.At(b.Min.X+sx, b.Min.Y+sy).RGBA()
					r, g, bl, a, n = r+uint64(cr), g+uint64(cg), bl+uint64(cb), a+uint64(ca), n+1
				}
			}
			i := out.PixOffset(x, y)
			if a == 0 {
				continue
			}
			out.Pix[i] = uint8(r * 0xff / a)
			out.Pix[i+1] = uint8(g * 0xff / a)
			out.Pix[i+2] = uint8(bl * 0xff / a)
			out.Pix[i+3] = uint8(a / n >> 8)
		}
	}
	return out
}

func deflate(b []byte) []byte {
	var out bytes.Buffer
	z := zlib.NewWriter(&out)
	z.Write(b)
	z.Close()
	return out.Bytes()
}

func uniqueFieldName(fields pdf.Value) (string, error) {
	if fields.Len() > 100_000 {
		return "", fail(2, "pdf", "modulo PDF con troppi campi")
	}
	used := map[string]bool{}
	for i := 0; i < fields.Len(); i++ {
		used[fields.Index(i).Key("T").Text()] = true
	}
	for n := 1; ; n++ {
		if name := "Signature" + strconv.Itoa(n); !used[name] {
			return name, nil
		}
	}
}

func inherited(v pdf.Value, key string) pdf.Value {
	for depth := 0; depth < 64 && !v.IsNull(); depth++ {
		if x := v.Key(key); !x.IsNull() {
			return x
		}
		v = v.Key("Parent")
	}
	return pdf.Value{}
}

// Serialisation of values read from the original file. References are kept
// as references; a reference to a missing object becomes null.

// objID is the object number and generation of an indirect value.
func objID(v pdf.Value) (uint32, uint16) {
	p := v.GetPtr()
	return p.GetID(), p.GetGen()
}

func ref(v pdf.Value) string {
	id, gen := objID(v)
	return fmt.Sprintf("%d %d R", id, gen)
}

func serializeDict(v pdf.Value, overrides map[string]string) []byte {
	var b bytes.Buffer
	b.WriteString("<<")
	keys := v.Keys()
	for k := range overrides {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(" /" + pdfName(k) + " ")
		if o, ok := overrides[k]; ok {
			b.WriteString(o)
		} else {
			writeKey(&b, v, k, 0)
		}
	}
	b.WriteString(" >>")
	return b.Bytes()
}

// appendArray copies the array in v[key] (if any) and adds item.
func appendArray(v pdf.Value, key, item string) []byte {
	var b bytes.Buffer
	b.WriteString("[")
	if arr := v.Key(key); arr.Kind() == pdf.Array {
		for i := 0; i < arr.Len(); i++ {
			writeIndex(&b, arr, i, 0)
			b.WriteString(" ")
		}
	}
	b.WriteString(item + "]")
	return b.Bytes()
}

// writeKey and writeIndex keep indirect references exactly as written in
// the file, including references the reader cannot resolve.
func writeKey(b *bytes.Buffer, v pdf.Value, k string, depth int) {
	if id, gen, ok := v.KeyRef(k); ok {
		fmt.Fprintf(b, "%d %d R", id, gen)
		return
	}
	writeValue(b, v.Key(k), depth)
}

func writeIndex(b *bytes.Buffer, v pdf.Value, i, depth int) {
	if id, gen, ok := v.IndexRef(i); ok {
		fmt.Fprintf(b, "%d %d R", id, gen)
		return
	}
	writeValue(b, v.Index(i), depth)
}

func writeValue(b *bytes.Buffer, v pdf.Value, depth int) {
	if depth > 64 {
		panic("PDF value too deep")
	}
	switch v.Kind() {
	case pdf.Null:
		b.WriteString("null")
	case pdf.Bool:
		b.WriteString(strconv.FormatBool(v.Bool()))
	case pdf.Integer:
		b.WriteString(strconv.FormatInt(v.Int64(), 10))
	case pdf.Real:
		// Shortest exact form: existing values are copied, never rounded.
		b.WriteString(strconv.FormatFloat(v.Float64(), 'f', -1, 64))
	case pdf.String:
		b.WriteString("<" + hex.EncodeToString([]byte(v.RawString())) + ">")
	case pdf.Name:
		b.WriteString("/" + pdfName(v.Name()))
	case pdf.Array:
		b.WriteString("[")
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				b.WriteString(" ")
			}
			writeIndex(b, v, i, depth+1)
		}
		b.WriteString("]")
	case pdf.Dict:
		b.WriteString("<<")
		for _, k := range v.Keys() {
			b.WriteString(" /" + pdfName(k) + " ")
			writeKey(b, v, k, depth+1)
		}
		b.WriteString(" >>")
	default:
		panic("direct stream in PDF dictionary")
	}
}

func pdfName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || strings.IndexByte("()<>[]{}/%#", c) >= 0 {
			fmt.Fprintf(&b, "#%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func num(f float64) string {
	return strconv.FormatFloat(math.Round(f*100)/100, 'f', -1, 64)
}

func pdfDate(t time.Time) string {
	_, offset := t.Zone()
	sign := "+"
	if offset < 0 {
		sign, offset = "-", -offset
	}
	return fmt.Sprintf("(D:%s%s%02d'%02d')", t.Format("20060102150405"), sign, offset/3600, offset%3600/60)
}

// pdfText encodes a text string: PDFDocEncoding-compatible ASCII as a
// literal, anything else as UTF-16BE with a byte order mark.
func pdfText(s string) string {
	ascii := true
	for _, r := range s {
		ascii = ascii && r >= 0x20 && r < 0x7f
	}
	if ascii {
		return pdfLiteral([]byte(s))
	}
	b := []byte{0xfe, 0xff}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u>>8), byte(u))
	}
	return "<" + hex.EncodeToString(b) + ">"
}

func pdfLiteral(s []byte) string {
	var b strings.Builder
	b.WriteByte('(')
	for _, c := range s {
		switch {
		case c == '(' || c == ')' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c > 0x7e:
			fmt.Fprintf(&b, "\\%03o", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte(')')
	return b.String()
}
