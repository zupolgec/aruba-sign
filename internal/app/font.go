package app

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"
)

// Lato (SIL Open Font License 1.1, see fonts/Lato-OFL.txt) is embedded in
// every visible signature as a TrueType subset, so the appearance renders
// the same everywhere and PDF/A documents stay conformant.
//
//go:embed fonts/Lato-Regular.ttf
var latoTTF []byte

var latoFont = sync.OnceValues(func() (*trueType, error) { return parseTrueType(latoTTF) })

type trueType struct {
	data                       []byte
	tables                     map[string][]byte
	unitsPerEm                 int
	numGlyphs                  int
	longLoca                   bool
	hMetrics                   int
	bbox                       [4]int16
	ascent, descent, capHeight int16
	cmap12, cmap4              []byte
}

func parseTrueType(data []byte) (*trueType, error) {
	bad := fail(2, "font", "carattere della firma non leggibile")
	if len(data) < 12 {
		return nil, bad
	}
	f := &trueType{data: data, tables: map[string][]byte{}}
	n := int(binary.BigEndian.Uint16(data[4:]))
	for i := 0; i < n; i++ {
		rec := 12 + 16*i
		if rec+16 > len(data) {
			return nil, bad
		}
		off, length := int(binary.BigEndian.Uint32(data[rec+8:])), int(binary.BigEndian.Uint32(data[rec+12:]))
		if off < 0 || length < 0 || off+length > len(data) {
			return nil, bad
		}
		f.tables[string(data[rec:rec+4])] = data[off : off+length]
	}
	head, maxp, hhea := f.tables["head"], f.tables["maxp"], f.tables["hhea"]
	if len(head) < 54 || len(maxp) < 6 || len(hhea) < 36 || f.tables["glyf"] == nil || f.tables["loca"] == nil || f.tables["hmtx"] == nil {
		return nil, bad
	}
	f.unitsPerEm = int(binary.BigEndian.Uint16(head[18:]))
	for i := range f.bbox {
		f.bbox[i] = int16(binary.BigEndian.Uint16(head[36+2*i:]))
	}
	f.longLoca = binary.BigEndian.Uint16(head[50:]) == 1
	f.numGlyphs = int(binary.BigEndian.Uint16(maxp[4:]))
	f.ascent, f.descent = int16(binary.BigEndian.Uint16(hhea[4:])), int16(binary.BigEndian.Uint16(hhea[6:]))
	f.hMetrics = int(binary.BigEndian.Uint16(hhea[34:]))
	f.capHeight = f.ascent
	if os2 := f.tables["OS/2"]; len(os2) >= 90 && binary.BigEndian.Uint16(os2) >= 2 {
		f.capHeight = int16(binary.BigEndian.Uint16(os2[88:]))
	}
	if f.unitsPerEm == 0 || f.hMetrics == 0 || len(f.tables["hmtx"]) < 4*f.hMetrics {
		return nil, bad
	}
	// Without a Unicode cmap (as in an embedded subset) no character maps.
	cmap := f.tables["cmap"]
	if len(cmap) < 4 {
		return f, nil
	}
	for i := 0; i < int(binary.BigEndian.Uint16(cmap[2:])); i++ {
		rec := 4 + 8*i
		if rec+8 > len(cmap) {
			return nil, bad
		}
		platform, encoding, off := binary.BigEndian.Uint16(cmap[rec:]), binary.BigEndian.Uint16(cmap[rec+2:]), int(binary.BigEndian.Uint32(cmap[rec+4:]))
		if platform != 3 || off+4 > len(cmap) {
			continue
		}
		switch format := binary.BigEndian.Uint16(cmap[off:]); {
		case encoding == 10 && format == 12:
			f.cmap12 = cmap[off:]
		case encoding == 1 && format == 4:
			f.cmap4 = cmap[off:]
		}
	}
	return f, nil
}

// glyph returns the glyph for r, 0 when the font has none.
func (f *trueType) glyph(r rune) uint16 {
	u16 := func(b []byte, at int) int {
		if at < 0 || at+2 > len(b) {
			return 0
		}
		return int(binary.BigEndian.Uint16(b[at:]))
	}
	if t := f.cmap12; t != nil && len(t) >= 16 {
		groups := int(binary.BigEndian.Uint32(t[12:]))
		for i := 0; i < groups && 16+12*i+12 <= len(t); i++ {
			g := t[16+12*i:]
			start, end, gid := binary.BigEndian.Uint32(g), binary.BigEndian.Uint32(g[4:]), binary.BigEndian.Uint32(g[8:])
			if uint32(r) >= start && uint32(r) <= end {
				return uint16(gid + uint32(r) - start)
			}
		}
		return 0
	}
	t := f.cmap4
	if t == nil || r > 0xffff {
		return 0
	}
	c := int(r)
	segX2 := u16(t, 6)
	for i := 0; i < segX2; i += 2 {
		end, start := u16(t, 14+i), u16(t, 16+segX2+i)
		if c > end || c < start {
			continue
		}
		delta, rangeAt := u16(t, 16+2*segX2+i), 16+3*segX2+i
		if ro := u16(t, rangeAt); ro != 0 {
			g := u16(t, rangeAt+ro+2*(c-start))
			if g == 0 {
				return 0
			}
			return uint16(g + delta)
		}
		return uint16(c + delta)
	}
	return 0
}

// advance is the horizontal advance of gid in 1/1000 em.
func (f *trueType) advance(gid uint16) int {
	i := min(int(gid), f.hMetrics-1)
	return int(binary.BigEndian.Uint16(f.tables["hmtx"][4*i:])) * 1000 / f.unitsPerEm
}

func (f *trueType) scaled(v int16) int { return int(v) * 1000 / f.unitsPerEm }

func (f *trueType) glyphData(gid int) []byte {
	loca, glyf := f.tables["loca"], f.tables["glyf"]
	var start, end int
	if f.longLoca {
		if 4*gid+8 > len(loca) {
			return nil
		}
		start, end = int(binary.BigEndian.Uint32(loca[4*gid:])), int(binary.BigEndian.Uint32(loca[4*gid+4:]))
	} else {
		if 2*gid+4 > len(loca) {
			return nil
		}
		start, end = 2*int(binary.BigEndian.Uint16(loca[2*gid:])), 2*int(binary.BigEndian.Uint16(loca[2*gid+2:]))
	}
	if start > end || end > len(glyf) {
		return nil
	}
	return glyf[start:end]
}

// components lists the glyphs a composite glyph is built from.
func components(g []byte) []uint16 {
	if len(g) < 10 || int16(binary.BigEndian.Uint16(g)) >= 0 {
		return nil
	}
	var out []uint16
	for at := 10; at+4 <= len(g); {
		flags := binary.BigEndian.Uint16(g[at:])
		out = append(out, binary.BigEndian.Uint16(g[at+2:]))
		at += 4
		if flags&1 != 0 {
			at += 4
		} else {
			at += 2
		}
		switch {
		case flags&8 != 0:
			at += 2
		case flags&0x40 != 0:
			at += 4
		case flags&0x80 != 0:
			at += 8
		}
		if flags&0x20 == 0 {
			break
		}
	}
	return out
}

// subset returns a font program keeping glyph numbers unchanged, with the
// outlines of the used glyphs (and their components) only, and the glyphs it
// contains.
func (f *trueType) subset(used map[uint16]bool) ([]byte, map[int]bool) {
	keep := map[int]bool{0: true}
	var add func(gid int, depth int)
	add = func(gid int, depth int) {
		if gid >= f.numGlyphs || keep[gid] && gid != 0 || depth > 16 {
			return
		}
		keep[gid] = true
		for _, c := range components(f.glyphData(gid)) {
			add(int(c), depth+1)
		}
	}
	for gid := range used {
		add(int(gid), 0)
	}
	var glyf, loca bytes.Buffer
	for gid := 0; gid < f.numGlyphs; gid++ {
		binary.Write(&loca, binary.BigEndian, uint32(glyf.Len()))
		if keep[gid] {
			glyf.Write(f.glyphData(gid))
			for glyf.Len()%4 != 0 {
				glyf.WriteByte(0)
			}
		}
	}
	binary.Write(&loca, binary.BigEndian, uint32(glyf.Len()))
	head := bytes.Clone(f.tables["head"])
	binary.BigEndian.PutUint32(head[8:], 0)  // checkSumAdjustment, set below
	binary.BigEndian.PutUint16(head[50:], 1) // long loca
	tables := map[string][]byte{"head": head, "loca": loca.Bytes(), "glyf": glyf.Bytes()}
	for _, tag := range []string{"hhea", "hmtx", "maxp", "cvt ", "fpgm", "prep", "OS/2", "post", "name"} {
		if t, ok := f.tables[tag]; ok {
			tables[tag] = t
		}
	}
	tags := make([]string, 0, len(tables))
	for tag := range tables {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	var out bytes.Buffer
	n := len(tags)
	entry := 1
	for entry*2 <= n {
		entry *= 2
	}
	shift := 0
	for 1<<shift < entry {
		shift++
	}
	binary.Write(&out, binary.BigEndian, []uint16{0x0001, 0x0000, uint16(n), uint16(entry * 16), uint16(shift), uint16(n*16 - entry*16)})
	offset := 12 + 16*n
	for _, tag := range tags {
		t := tables[tag]
		out.WriteString(tag)
		binary.Write(&out, binary.BigEndian, []uint32{tableSum(t), uint32(offset), uint32(len(t))})
		offset += (len(t) + 3) &^ 3
	}
	headAt := 0
	for _, tag := range tags {
		if tag == "head" {
			headAt = out.Len()
		}
		out.Write(tables[tag])
		for out.Len()%4 != 0 {
			out.WriteByte(0)
		}
	}
	font := out.Bytes()
	binary.BigEndian.PutUint32(font[headAt+8:], 0xB1B0AFBA-tableSum(font))
	return font, keep
}

func tableSum(b []byte) uint32 {
	var sum uint32
	for i := 0; i < len(b); i += 4 {
		var word [4]byte
		copy(word[:], b[i:])
		sum += binary.BigEndian.Uint32(word[:])
	}
	return sum
}

// embedFont writes Lato as a Type0/CIDFontType2 font with Identity-H
// encoding covering the given glyphs, with widths, ToUnicode and CIDSet.
func (w *pdfUpdate) embedFont(f *trueType, used map[uint16]rune) uint32 {
	gids := make([]int, 0, len(used))
	set := map[uint16]bool{}
	for g := range used {
		gids = append(gids, int(g))
		set[g] = true
	}
	sort.Ints(gids)
	// Subset tag: six letters derived from the glyph set.
	tag := make([]byte, 6)
	h := uint32(2166136261)
	for _, g := range gids {
		h = (h ^ uint32(g)) * 16777619
	}
	for i := range tag {
		tag[i] = 'A' + byte(h%26)
		h /= 26
	}
	name := string(tag) + "+Lato-Regular"

	program, kept := f.subset(set)
	fileID := w.alloc()
	w.stream(fileID, fmt.Sprintf("/Length1 %d /Filter /FlateDecode", len(program)), deflate(program))

	// The CIDSet lists exactly the glyphs with outline data in the program:
	// components included, empty glyphs such as space left out.
	maxGid := 0
	for g := range kept {
		maxGid = max(maxGid, g)
	}
	cidSet := make([]byte, maxGid/8+1)
	for g := range kept {
		if len(f.glyphData(g)) > 0 {
			cidSet[g/8] |= 0x80 >> (g % 8)
		}
	}
	setID := w.alloc()
	w.stream(setID, "/Filter /FlateDecode", deflate(cidSet))

	descID := w.alloc()
	w.object(descID, 0, []byte(fmt.Sprintf("<< /Type /FontDescriptor /FontName /%s /Flags 32 /FontBBox [%d %d %d %d] /ItalicAngle 0 /Ascent %d /Descent %d /CapHeight %d /StemV 80 /FontFile2 %d 0 R /CIDSet %d 0 R >>",
		name, f.scaled(f.bbox[0]), f.scaled(f.bbox[1]), f.scaled(f.bbox[2]), f.scaled(f.bbox[3]), f.scaled(f.ascent), f.scaled(f.descent), f.scaled(f.capHeight), fileID, setID)))

	var widths, cmap bytes.Buffer
	for _, g := range gids {
		fmt.Fprintf(&widths, "%d [%d] ", g, f.advance(uint16(g)))
	}
	cmap.WriteString("/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def /CMapName /Adobe-Identity-UCS def /CMapType 2 def 1 begincodespacerange <0000> <FFFF> endcodespacerange\n")
	for i := 0; i < len(gids); i += 100 {
		chunk := gids[i:min(i+100, len(gids))]
		fmt.Fprintf(&cmap, "%d beginbfchar\n", len(chunk))
		for _, g := range chunk {
			fmt.Fprintf(&cmap, "<%04X> <%s>\n", g, utf16Hex(used[uint16(g)]))
		}
		cmap.WriteString("endbfchar\n")
	}
	cmap.WriteString("endcmap CMapName currentdict /CMap defineresource pop end end\n")
	toUnicodeID := w.alloc()
	w.stream(toUnicodeID, "/Filter /FlateDecode", deflate(cmap.Bytes()))

	cidID := w.alloc()
	w.object(cidID, 0, []byte(fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /%s /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor %d 0 R /W [%s] /CIDToGIDMap /Identity >>", name, descID, bytes.TrimSpace(widths.Bytes()))))
	fontID := w.alloc()
	w.object(fontID, 0, []byte(fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H /DescendantFonts [%d 0 R] /ToUnicode %d 0 R >>", name, cidID, toUnicodeID)))
	return fontID
}

func utf16Hex(r rune) string {
	if r > 0xffff {
		r -= 0x10000
		return fmt.Sprintf("%04X%04X", 0xd800+(r>>10), 0xdc00+(r&0x3ff))
	}
	return fmt.Sprintf("%04X", r)
}

// fontCovers reports whether every character of s has a glyph in Lato.
func fontCovers(s string) bool {
	f, e := latoFont()
	if e != nil {
		return false
	}
	for _, r := range s {
		if f.glyph(r) == 0 {
			return false
		}
	}
	return true
}
