package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClockSkewWarnsBeforeSigning(t *testing.T) {
	for _, tc := range []struct {
		offset time.Duration
		warn   bool
	}{{0, false}, {20 * time.Second, false}, {-5 * time.Minute, true}, {3 * time.Minute, true}} {
		c, f, dir := integrationCLI(t)
		f.serverOffset = tc.offset
		in := filepath.Join(dir, "a.txt")
		os.WriteFile(in, []byte("x"), 0o600)
		if e := executeOperation(c, "sign", "--format", "cades", in); e != nil {
			t.Fatal(e)
		}
		out := c.Out.(*bytes.Buffer).String()
		if got := strings.Contains(out, "clock_skew"); got != tc.warn {
			t.Fatalf("offset %v: warning=%v\n%s", tc.offset, got, out)
		}
	}
}
