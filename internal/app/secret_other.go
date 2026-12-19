//go:build !darwin && !linux && !windows

package app

import (
	"context"
	"math"
	"os"
	"sync"

	"golang.org/x/term"
)

// On other systems the prompt is not cancellable. The guard keeps the
// console state from before the prompt, so a forced exit can put it back
// even though x/term would restore it only when the read returns.
type echoGuard struct {
	mu     sync.Mutex
	closed bool
	fd     int
	saved  *term.State
}

func (g *echoGuard) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	if g.saved != nil {
		term.Restore(g.fd, g.saved)
		g.saved = nil
	}
}

func (c *CLI) readSecret(ctx context.Context, f *os.File) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	fd := int(f.Fd())
	c.echo.mu.Lock()
	if c.echo.closed {
		c.echo.mu.Unlock()
		return nil, context.Canceled
	}
	if state, e := term.GetState(fd); e == nil {
		c.echo.fd, c.echo.saved = fd, state
	}
	c.echo.mu.Unlock()
	defer func() {
		c.echo.mu.Lock()
		c.echo.saved = nil
		c.echo.mu.Unlock()
	}()
	return term.ReadPassword(fd)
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
