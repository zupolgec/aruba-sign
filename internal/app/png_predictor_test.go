package app

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"testing"

	"github.com/digitorus/pdf"
)

// pngIDAT returns the zlib stream of a PNG: rows prefixed by a per-row
// filter type, exactly what PDF FlateDecode with Predictor 15 expects.
func pngIDAT(t *testing.T, img image.Image) []byte {
	var b bytes.Buffer
	if e := (&png.Encoder{CompressionLevel: png.NoCompression}).Encode(&b, img); e != nil {
		t.Fatal(e)
	}
	data := b.Bytes()[8:]
	var idat []byte
	for len(data) >= 12 {
		n := binary.BigEndian.Uint32(data)
		if string(data[4:8]) == "IDAT" {
			idat = append(idat, data[8:8+n]...)
		}
		data = data[12+n:]
	}
	return idat
}
func TestFlatePNGPredictors(t *testing.T) {
	gray := image.NewGray(image.Rect(0, 0, 37, 23))
	rgb := image.NewNRGBA(image.Rect(0, 0, 29, 17))
	for y := 0; y < 23; y++ {
		for x := 0; x < 37; x++ {
			gray.SetGray(x, y, color.Gray{uint8(x*x*7 + y*13 + x*y)})
		}
	}
	for y := 0; y < 17; y++ {
		for x := 0; x < 29; x++ {
			rgb.SetNRGBA(x, y, color.NRGBA{uint8(x * 9), uint8(y*31 + x), uint8(x ^ y*5), uint8(100 + x*y)})
		}
	}
	for _, tc := range []struct {
		name   string
		stream []byte
		params string
		want   []byte
	}{
		{"gray", pngIDAT(t, gray), "/Predictor 15 /Columns 37 /Colors 1 /BitsPerComponent 8", gray.Pix},
		{"rgba", pngIDAT(t, rgb), "/Predictor 15 /Columns 29 /Colors 4 /BitsPerComponent 8", rgb.Pix},
	} {
		var b bytes.Buffer
		b.WriteString("%PDF-1.4\n")
		o1 := b.Len()
		b.WriteString("1 0 obj\n<< /Type /Catalog /X 2 0 R >>\nendobj\n")
		o2 := b.Len()
		fmt.Fprintf(&b, "2 0 obj\n<< /Length %d /Filter /FlateDecode /DecodeParms << %s >> >>\nstream\n", len(tc.stream), tc.params)
		b.Write(tc.stream)
		b.WriteString("\nendstream\nendobj\n")
		x := b.Len()
		fmt.Fprintf(&b, "xref\n0 3\n0000000000 65535 f \n%010d 00000 n \n%010d 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", o1, o2, x)
		r, e := pdf.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
		if e != nil {
			t.Fatal(e)
		}
		got, e := io.ReadAll(r.Trailer().Key("Root").Key("X").Reader())
		if e != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("%s: decoded %d bytes, want %d, err %v", tc.name, len(got), len(tc.want), e)
		}
	}
}
func TestFlatePNGPredictorRowIsBounded(t *testing.T) {
	var compressed bytes.Buffer
	z := zlib.NewWriter(&compressed)
	z.Write([]byte{0, 1, 2, 3})
	z.Close()
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	o1 := b.Len()
	b.WriteString("1 0 obj\n<< /Type /Catalog /X 2 0 R >>\nendobj\n")
	o2 := b.Len()
	fmt.Fprintf(&b, "2 0 obj\n<< /Length %d /Filter /FlateDecode /DecodeParms << /Predictor 15 /Columns 1048576 /Colors 32 /BitsPerComponent 16 >> >>\nstream\n", compressed.Len())
	b.Write(compressed.Bytes())
	b.WriteString("\nendstream\nendobj\n")
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 3\n0000000000 65535 f \n%010d 00000 n \n%010d 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", o1, o2, x)
	r, e := pdf.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("oversized predictor row accepted")
		}
	}()
	io.ReadAll(r.Trailer().Key("Root").Key("X").Reader())
}
