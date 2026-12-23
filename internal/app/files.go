package app

import (
	"golang.org/x/text/unicode/norm"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Input struct {
	Path, Output string
	Data         []byte
}

func outputName(path, dir, operation, format string) string {
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	switch operation {
	case "sign":
		if format == "pades" {
			base = stem + ".signed.pdf"
		} else {
			base += ".p7m"
		}
	case "cosign":
		base = stem + ".cosigned" + ext
	case "countersign":
		base = stem + ".countersigned.p7m"
	case "timestamp":
		switch format {
		case "tsr", "tsd":
			base += "." + format
		default:
			base = stem + ".timestamped" + ext
		}
	}
	if dir == "" {
		dir = filepath.Dir(path)
	}
	return filepath.Join(dir, base)
}
func prepare(paths []string, dir, operation, format string) ([]Input, error) {
	var inputs []Input
	seen := map[string]bool{}
	probed := map[string]bool{}
	total := 0
	for _, path := range paths {
		abs, e := filepath.Abs(path)
		if e != nil {
			return nil, e
		}
		st, e := os.Lstat(abs)
		if e != nil || !st.Mode().IsRegular() {
			return nil, fail(2, "input", "servono file regolari; symlink non ammessi")
		}
		data, e := readLimited(abs)
		if e != nil {
			return nil, e
		}
		total += len(data)
		if total > 64_000_000 {
			return nil, fail(2, "batch_size", "il batch supera il limite locale di 64 MB")
		}
		if format == "pades" && !isPDF(data) {
			return nil, fail(2, "format", "PAdES accetta soltanto PDF")
		}
		if format == "pades" {
			if e := pdfModificationAllowed(data); e != nil {
				return nil, e
			}
		}
		if operation == "sign" {
			if _, e := parseCMS(data); e == nil {
				return nil, fail(2, "already_signed", "input già firmato: usare cosign o countersign")
			}
			// A CAdES envelope around a PAdES-signed PDF does not nest signatures.
			if format == "pades" {
				ss, e := pdfEnvelopes(data)
				if e != nil {
					return nil, e
				}
				if len(ss) > 0 {
					return nil, inFile(abs, fail(2, "already_signed", "PDF già firmato: usare cosign"))
				}
			}
		}
		output := outputName(abs, dir, operation, format)
		output, e = filepath.Abs(output)
		if e != nil {
			return nil, e
		}
		key := output
		if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
			key = strings.ToLower(norm.NFC.String(output))
		}
		if seen[key] {
			return nil, fail(2, "collision", "destinazioni duplicate nel batch")
		}
		seen[key] = true
		if _, e = os.Lstat(output); !os.IsNotExist(e) {
			return nil, fail(2, "exists", "output già presente o non accessibile: non sovrascrivo "+filepath.Base(output))
		}
		parent, e := os.Stat(filepath.Dir(output))
		if e != nil || !parent.IsDir() {
			return nil, fail(2, "output", "directory output inesistente")
		}
		if !probed[filepath.Dir(output)] {
			if e := probeOutputDir(filepath.Dir(output)); e != nil {
				return nil, e
			}
			probed[filepath.Dir(output)] = true
		}
		inputs = append(inputs, Input{abs, output, data})
	}
	return inputs, nil
}
func publish(path string, data []byte) error {
	// Hard linking a flushed same-directory temp file provides atomic no-clobber
	// publication. Unsupported filesystems fail explicitly instead of using rename.
	f, e := os.CreateTemp(filepath.Dir(path), ".aruba-sign-*")
	if e != nil {
		return fail(2, "output", "output non scrivibile")
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return fail(2, "output", "scrittura output incompleta")
	}
	if e = os.Link(f.Name(), path); e != nil {
		return fail(2, "output", "pubblicazione atomica rifiutata; nessun output sovrascritto")
	}
	return nil
}

func preflightDestination(path string) error {
	parent, e := os.Stat(filepath.Dir(path))
	if e != nil || !parent.IsDir() {
		return fail(2, "output", "directory destinazione inesistente")
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".aruba-preflight-*")
	if e != nil {
		return fail(2, "output", "directory destinazione non scrivibile")
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return nil
}

// probeOutputDir checks, before anything is signed, that publish will work
// there: a temp file can be written and hard linked. A failure found only
// after signing would throw away a signature already issued.
func probeOutputDir(dir string) error {
	f, e := os.CreateTemp(dir, ".aruba-sign-probe-*")
	if e != nil {
		return &Error{Code: 2, Kind: "output", Message: "directory output non scrivibile: " + dir, Hint: "scegliere un'altra destinazione con --output-dir"}
	}
	name := f.Name()
	f.Close()
	defer os.Remove(name)
	link := name + ".link"
	if e := os.Link(name, link); e != nil {
		return &Error{Code: 2, Kind: "output", Message: "la directory output non permette la pubblicazione atomica: " + dir, Hint: "scegliere un'altra destinazione con --output-dir"}
	}
	os.Remove(link)
	return nil
}
