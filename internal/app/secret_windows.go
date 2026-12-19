package app

import (
	"context"
	"io"
	"math"
	"os"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// echoGuard turns console echo off for a secret and back on. Echo goes off
// under the same lock that a forced exit takes to put it back, so the exit
// can never restore too early and leave echo off behind it.
type echoGuard struct {
	mu      sync.Mutex
	closed  bool
	handle  windows.Handle
	saved   uint32
	enabled bool
}

func (g *echoGuard) restoreLocked() {
	if g.enabled {
		windows.SetConsoleMode(g.handle, g.saved)
		g.enabled = false
	}
}

func (g *echoGuard) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	g.restoreLocked()
}

// readSecret reads one line without echo. The console read is not
// cancellable; a forced exit restores the mode anyway.
func (c *CLI) readSecret(ctx context.Context, f *os.File) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	h := windows.Handle(f.Fd())
	g := &c.echo
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, context.Canceled
	}
	var mode uint32
	if e := windows.GetConsoleMode(h, &mode); e != nil {
		g.mu.Unlock()
		return nil, fail(3, "input", "input privato non leggibile")
	}
	quiet := mode&^windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT
	if e := windows.SetConsoleMode(h, quiet); e != nil {
		g.mu.Unlock()
		return nil, fail(3, "input", "input privato non leggibile")
	}
	g.handle, g.saved, g.enabled = h, mode, true
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.restoreLocked()
		g.mu.Unlock()
	}()
	var out []byte
	var buf [1]byte
	for {
		n, e := f.Read(buf[:])
		if n == 1 {
			switch buf[0] {
			case '\n':
				return out, nil
			case '\r':
			case '\b':
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
			default:
				out = append(out, buf[0])
			}
			continue
		}
		if e == io.EOF && len(out) > 0 {
			return out, nil
		}
		if e == nil {
			e = io.EOF
		}
		return nil, e
	}
}

func checkPrivateFD(fd int) error {
	if fd > math.MaxInt32 {
		return fail(2, "secret_fd", "descriptor non valido")
	}
	if term.IsTerminal(fd) {
		return fail(2, "secret_fd", "il descriptor privato non può essere un terminale")
	}
	return nil
}
