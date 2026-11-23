package app

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"image"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/digitorus/pdf"
)

// Appearance places a visible PAdES signature: a rectangle in PDF points,
// origin at the bottom left of the page, as accepted by ARSS. At signing time
// the text becomes three lines like the Aruba Sign app: Text (or the holder
// name), local date and time, UTC offset.
type Appearance struct {
	Page  int
	Rect  [4]int
	Text  string
	Image []byte
}

// Placement is where the visible signature of one file goes.
type Placement struct {
	Page int    `json:"page"`
	Rect [4]int `json:"rect"`
}

// loadPlacements reads a JSON object mapping each PDF to its page and
// rectangle. Relative paths are resolved against the placements file's
// directory; other keys of an entry (e.g. notes) are ignored.
func loadPlacements(path string) (map[string]Placement, error) {
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	f, e := os.Open(abs)
	if e != nil {
		return nil, fail(2, "placements", "--placements non leggibile")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		return nil, fail(2, "placements", "--placements: massimo 1 MB")
	}
	var raw map[string]struct {
		Page *int   `json:"page"`
		Rect []*int `json:"rect"`
	}
	if json.Unmarshal(b, &raw) != nil {
		return nil, fail(2, "placements", `--placements: serve un oggetto JSON {"file.pdf": {"page": N, "rect": [x1, y1, x2, y2]}} con coordinate intere`)
	}
	out := map[string]Placement{}
	for key, v := range raw {
		if v.Page == nil || len(v.Rect) != 4 || *v.Page < 1 || v.Rect[0] == nil || v.Rect[1] == nil || v.Rect[2] == nil || v.Rect[3] == nil {
			return nil, fail(2, "placements", "--placements: "+key+": servono page (da 1) e rect [x1, y1, x2, y2]")
		}
		if !filepath.IsAbs(key) {
			key = filepath.Join(filepath.Dir(abs), key)
		}
		key = filepath.Clean(key)
		if _, dup := out[key]; dup {
			return nil, fail(2, "placements", "--placements: file indicato più volte: "+filepath.Base(key))
		}
		out[key] = Placement{*v.Page, [4]int{*v.Rect[0], *v.Rect[1], *v.Rect[2], *v.Rect[3]}}
	}
	return out, nil
}

func (p Placement) rect() string {
	return strconv.Itoa(p.Rect[0]) + "," + strconv.Itoa(p.Rect[1]) + "," + strconv.Itoa(p.Rect[2]) + "," + strconv.Itoa(p.Rect[3])
}

// appearanceImage resolves the image of a named appearance (or of the
// profile default when a visible signature is requested without a name).
func (c *CLI) appearanceImage(name, image string, visible bool) (string, error) {
	if name != "" && image != "" {
		return "", fail(2, "appearance", "scegliere --appearance oppure --image")
	}
	if image == "" && name == "" && !visible {
		return "", nil
	}
	_, cfg, e := c.config()
	if e != nil {
		return "", e
	}
	profileName := c.Profile
	if profileName == "" {
		profileName = cfg.Default
	}
	profile, known := cfg.Profiles[profileName]
	restricted := known && len(profile.Appearances) > 0
	// A profile with an allow list only signs with those appearances: no
	// ad-hoc image and no implicit plain signature.
	if image != "" {
		if restricted {
			return "", fail(2, "appearance", "questo profilo consente solo gli aspetti configurati: usare --appearance")
		}
		return image, nil
	}
	if name == "" && known {
		name = profile.DefaultAppearance
	}
	if name == "" {
		if restricted {
			return "", fail(2, "appearance", "questo profilo richiede --appearance fra quelli consentiti")
		}
		return "", nil
	}
	preset, ok := cfg.Appearances[name]
	if !ok {
		return "", fail(2, "appearance", "aspetto della firma non configurato; usare appearance add")
	}
	if restricted && !slices.Contains(profile.Appearances, name) {
		return "", fail(2, "appearance", "aspetto della firma non consentito per questo profilo")
	}
	return preset.Image, nil
}

func parseAppearance(operation, format string, page int, rect, text, imagePath, name string) (*Appearance, error) {
	if rect == "" && page == 0 && text == "" && imagePath == "" && name == "" {
		return nil, nil
	}
	if operation != "sign" && operation != "cosign" || format != "pades" {
		return nil, fail(2, "appearance", "firma visibile disponibile solo per sign e cosign con --format pades")
	}
	if rect == "" {
		return nil, fail(2, "appearance", "per la firma visibile indicare --rect x1,y1,x2,y2")
	}
	a := &Appearance{Page: page, Text: text}
	if a.Page == 0 {
		a.Page = 1
	}
	if a.Page < 1 {
		return nil, fail(2, "appearance", "--page deve essere 1 o maggiore")
	}
	parts := strings.Split(rect, ",")
	if len(parts) != 4 {
		return nil, fail(2, "appearance", "--rect richiede quattro numeri: x1,y1,x2,y2")
	}
	for i, p := range parts {
		n, e := strconv.Atoi(strings.TrimSpace(p))
		if e != nil || n < 0 || n > 14400 {
			return nil, fail(2, "appearance", "--rect richiede coordinate intere in punti PDF")
		}
		a.Rect[i] = n
	}
	if a.Rect[0] >= a.Rect[2] || a.Rect[1] >= a.Rect[3] {
		return nil, fail(2, "appearance", "--rect: x1,y1 è l'angolo in basso a sinistra, x2,y2 quello in alto a destra")
	}
	if len([]rune(text)) > 200 || strings.IndexFunc(text, unicode.IsControl) >= 0 {
		return nil, fail(2, "appearance", "--text: massimo 200 caratteri su una riga")
	}
	if !fontCovers(text) {
		return nil, fail(2, "appearance", "--text: caratteri non disponibili nella firma visibile")
	}

	if imagePath != "" {
		image, e := readAppearanceImage(imagePath)
		if e != nil {
			return nil, e
		}
		a.Image = image
	}
	return a, nil
}

// readAppearanceImage accepts a PNG or JPEG of at most 1 MB.
func readAppearanceImage(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, fail(2, "appearance", "--image non leggibile")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		return nil, fail(2, "appearance", "--image: massimo 1 MB")
	}
	if !bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) && !bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}) {
		return nil, fail(2, "appearance", "--image: usare un file PNG o JPEG")
	}
	// Decoded in full now, so a damaged file fails before any credential.
	if cfg, _, e := image.DecodeConfig(bytes.NewReader(b)); e != nil || cfg.Width*cfg.Height > maxImagePixels {
		return nil, fail(2, "appearance", "--image non leggibile o troppo grande")
	}
	if _, _, e := image.Decode(bytes.NewReader(b)); e != nil {
		return nil, fail(2, "appearance", "--image danneggiata o incompleta")
	}
	return b, nil
}

// checkAppearance verifies locally that the page exists and the rectangle
// lies inside its MediaBox, before credentials are read.
func checkAppearance(data []byte, a *Appearance) (err error) {
	defer func() {
		if recover() != nil {
			err = fail(2, "appearance", "pagine del PDF non analizzabili")
		}
	}()
	r, e := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return fail(2, "pdf", "PDF non leggibile")
	}
	pages, e := pdfPages(r.Trailer().Key("Root"))
	if e != nil {
		return e
	}
	if a.Page > len(pages) {
		return fail(2, "appearance", "--page oltre il numero di pagine del PDF")
	}
	page := pages[a.Page-1]
	rotation, ok := pageRotation(page)
	if !ok {
		return fail(2, "appearance", "rotazione della pagina non valida")
	}
	// The size as the reader sees it, on a rotated page too.
	seenW, seenH := a.Rect[2]-a.Rect[0], a.Rect[3]-a.Rect[1]
	if rotation == 90 || rotation == 270 {
		seenW, seenH = seenH, seenW
	}
	if seenW < minRectWidth || seenH < minRectHeight {
		return fail(2, "appearance", "--rect troppo piccolo: almeno 60×20 punti come appare sulla pagina")
	}
	// The visible area is the crop box clipped to the media box.
	llx, lly, urx, ury, ok := pageBox(inheritedMediaBox(page))
	if !ok {
		return fail(2, "appearance", "dimensioni della pagina non disponibili")
	}
	if cx0, cy0, cx1, cy1, ok := pageBox(inherited(page, "CropBox")); ok {
		llx, lly, urx, ury = max(llx, cx0), max(lly, cy0), min(urx, cx1), min(ury, cy1)
	}
	if float64(a.Rect[0]) < llx || float64(a.Rect[1]) < lly || float64(a.Rect[2]) > urx || float64(a.Rect[3]) > ury {
		return fail(2, "appearance", "--rect esce dall'area visibile della pagina")
	}
	return nil
}

func pageBox(box pdf.Value) (llx, lly, urx, ury float64, ok bool) {
	if box.Len() != 4 {
		return 0, 0, 0, 0, false
	}
	llx, lly = min(box.Index(0).Float64(), box.Index(2).Float64()), min(box.Index(1).Float64(), box.Index(3).Float64())
	urx, ury = max(box.Index(0).Float64(), box.Index(2).Float64()), max(box.Index(1).Float64(), box.Index(3).Float64())
	return llx, lly, urx, ury, true
}

// Smallest rectangle that still holds the three text lines legibly.
const minRectWidth, minRectHeight = 60, 20

// inheritedMediaBox walks the page tree upwards with a bound, since Parent
// links in a malformed file may loop.
func inheritedMediaBox(v pdf.Value) pdf.Value {
	for depth := 0; depth < 64 && !v.IsNull(); depth++ {
		if box := v.Key("MediaBox"); !box.IsNull() {
			return box
		}
		v = v.Key("Parent")
	}
	return pdf.Value{}
}

// appStyleText reproduces the Aruba Sign app text: holder name in title case,
// local date and time, then the UTC offset on its own line. The server's own
// date line is disabled (bShowDateTime=false).
func appStyleText(cert *x509.Certificate, at time.Time) string {
	return appText(holderName(cert), at)
}

func appText(first string, at time.Time) string {
	return first + "\n" + at.Format("02.01.2006 15:04:05") + "\n" + at.Format("GMT-07:00")
}

func holderName(cert *x509.Certificate) string {
	var given, surname string
	for _, n := range cert.Subject.Names {
		value, _ := n.Value.(string)
		switch {
		case n.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 42}):
			given = value
		case n.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 4}):
			surname = value
		}
	}
	name := strings.TrimSpace(given + " " + surname)
	if given == "" || surname == "" {
		name = cert.Subject.CommonName
	}
	return titleCase(name)
}

func titleCase(s string) string {
	out := []rune(strings.ToLower(s))
	start := true
	for i, r := range out {
		if start && unicode.IsLetter(r) {
			out[i] = unicode.ToUpper(r)
		}
		start = r == ' ' || r == '\'' || r == '-'
	}
	return string(out)
}
