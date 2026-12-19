//go:build darwin || linux

package app

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// echoGuard turns terminal echo off for a secret and back on. Main closes it
// before a forced exit: from then on echo stays on, even if the command is
// still about to ask for something.
type echoGuard struct {
	mu      sync.Mutex
	closed  bool
	fd      int
	saved   *unix.Termios
	enabled bool
}

func (g *echoGuard) disable(fd int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	old, e := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if e != nil {
		return false
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	quiet.Iflag |= unix.ICRNL
	if unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet) != nil {
		return false
	}
	g.fd, g.saved, g.enabled = fd, old, true
	return true
}

// restoreLocked puts echo back. With discard, it first throws away what was
// typed and not yet read, so a half-typed secret never reaches the shell.
func (g *echoGuard) restoreLocked(discard bool) {
	if g.enabled {
		if discard {
			flushInput(g.fd)
		}
		unix.IoctlSetTermios(g.fd, ioctlSetTermios, g.saved)
		g.enabled = false
	}
}

func (g *echoGuard) restore(discard bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.restoreLocked(discard)
}

func (g *echoGuard) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	g.restoreLocked(true)
}

// readSecret reads one line without echo. It polls instead of blocking, so it
// stops as soon as ctx is cancelled and leaves no reader behind.
func (c *CLI) readSecret(ctx context.Context, f *os.File) ([]byte, error) {
	fd := int(f.Fd())
	if !c.echo.disable(fd) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fail(3, "input", "input privato non leggibile")
	}
	var out []byte
	var buf [1]byte
	for {
		if ctx.Err() != nil {
			c.echo.restore(true)
			return nil, ctx.Err()
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(fds, 100)
		if errors.Is(e, unix.EINTR) || e == nil && n == 0 {
			continue
		}
		if e != nil {
			c.echo.restore(true)
			return nil, e
		}
		r, e := unix.Read(fd, buf[:])
		if errors.Is(e, unix.EINTR) || errors.Is(e, unix.EAGAIN) {
			continue
		}
		if r == 1 {
			switch buf[0] {
			case '\b':
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
			case '\n':
				c.echo.restore(false)
				return out, nil
			case '\r':
			default:
				out = append(out, buf[0])
			}
			continue
		}
		c.echo.restore(false)
		if e == nil && len(out) > 0 {
			return out, nil
		}
		if e == nil {
			e = io.EOF
		}
		return nil, e
	}
}

// checkPrivateFD accepts only a descriptor the caller handed over: open,
// inherited (the runtime's own descriptors are close-on-exec) and not a
// terminal, where a secret would be typed with echo on.
func checkPrivateFD(fd int) error {
	if fd > math.MaxInt32 {
		return fail(2, "secret_fd", "descriptor non valido")
	}
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if e != nil || flags&unix.FD_CLOEXEC != 0 {
		return &Error{Code: 2, Kind: "secret_fd", Message: "descriptor " + strconv.Itoa(fd) + " non passato al comando", Hint: "aprirlo nella shell, per esempio " + strconv.Itoa(fd) + "< file"}
	}
	if _, e := unix.IoctlGetTermios(fd, ioctlGetTermios); e == nil {
		return fail(2, "secret_fd", "il descriptor privato non può essere un terminale")
	}
	return nil
}
