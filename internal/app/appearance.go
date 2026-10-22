package app

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/digitorus/pdf"
)

// Appearance places a visible PAdES signature: a rectangle in PDF points,
// origin at the bottom left of the page, as accepted by ARSS.
type Appearance struct {
	Page  int
	Rect  [4]int
	Text  string
	Image []byte
}

func parseAppearance(operation, format string, page int, rect, text, imagePath string) (*Appearance, error) {
	if rect == "" && page == 0 && text == "" && imagePath == "" {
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
	if a.Page > r.NumPage() {
		return fail(2, "appearance", "--page oltre il numero di pagine del PDF")
	}
	box := inheritedMediaBox(r.Page(a.Page).V)
	if box.Len() != 4 {
		return fail(2, "appearance", "dimensioni della pagina non disponibili")
	}
	llx, lly := min(box.Index(0).Float64(), box.Index(2).Float64()), min(box.Index(1).Float64(), box.Index(3).Float64())
	urx, ury := max(box.Index(0).Float64(), box.Index(2).Float64()), max(box.Index(1).Float64(), box.Index(3).Float64())
	if float64(a.Rect[0]) < llx || float64(a.Rect[1]) < lly || float64(a.Rect[2]) > urx || float64(a.Rect[3]) > ury {
		return fail(2, "appearance", "--rect esce dalla pagina")
	}
	return nil
}

// element follows the pdfSignApparence sequence order of the ARSS schema.
func (a *Appearance) element() Element {
	var children []Element
	if len(a.Image) > 0 {
		children = append(children, el("imageBin", base64.StdEncoding.EncodeToString(a.Image)))
	}
	children = append(children,
		el("leftx", strconv.Itoa(a.Rect[0])),
		el("lefty", strconv.Itoa(a.Rect[1])),
		el("page", strconv.Itoa(a.Page)),
		el("rightx", strconv.Itoa(a.Rect[2])),
		el("righty", strconv.Itoa(a.Rect[3])),
	)
	if a.Text != "" {
		children = append(children, el("testo", a.Text))
	}
	return el("Apparence", "", children...)
}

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
