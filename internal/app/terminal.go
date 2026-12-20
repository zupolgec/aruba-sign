package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

// interruptGrace is how long the first Ctrl-C or SIGTERM waits for the
// command to stop cleanly; a second signal exits at once.
const interruptGrace = 5 * time.Second

// printMode is what the parser read for --json and the stderr colors. Until
// the command starts, Main uses what scanGlobalFlags found in the raw args.
type printMode struct{ json, errColor bool }

// Main runs the command line and returns the exit code. It owns the signals,
// so a cancelled run exits 130 (SIGINT) or 143 (SIGTERM). The run goroutine
// and Main share only atomics, mutex-guarded state and what scanGlobalFlags
// set before the goroutine started.
func Main(args []string, in io.Reader, out, errout io.Writer) int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	// A closed stdout or stderr must make writes fail with EPIPE, not kill
	// the process before it releases its lock and reports what it did.
	pipes := make(chan os.Signal, 1)
	signal.Notify(pipes, syscall.SIGPIPE)
	defer signal.Stop(pipes)

	c := &CLI{In: in, Out: out, Err: errout}
	c.scanGlobalFlags(args)
	removeOldBinary()
	done := make(chan error, 1)
	go func() { done <- c.run(ctx, args) }()
	var received os.Signal
	var grace <-chan time.Time
	// printBounded writes a message without letting a full stderr hold the
	// exit: a signal or the limit, when there is one, cuts it short.
	printBounded := func(err error, code int, limit <-chan time.Time) os.Signal {
		written := make(chan struct{})
		go func() { c.reportError(err, code); close(written) }()
		select {
		case <-written:
		case s := <-signals:
			return s
		case <-limit:
		}
		return nil
	}
	// forced exits without waiting for the command: the terminal and the
	// lock first, then the message only if stderr takes it right away.
	forced := func(limit time.Duration) int {
		code := signalExitCode(received)
		c.echo.close()
		c.runCleanups()
		printBounded(interrupted(), code, time.After(limit))
		return code
	}
	for {
		select {
		case err := <-done:
			code := ExitCode(err)
			// A command that finished successfully despite the signal exits 0:
			// a signal code could make a script repeat a signature that exists.
			if received != nil && code != 0 {
				code = signalExitCode(received)
			}
			// After a signal the grace period also bounds this last message.
			if s := printBounded(err, code, grace); s != nil && code != 0 {
				if received == nil {
					received = s
				}
				return signalExitCode(received)
			}
			return code
		case s := <-signals:
			if received != nil {
				return forced(50 * time.Millisecond)
			}
			received = s
			cancel()
			grace = time.After(interruptGrace)
		case <-grace:
			return forced(50 * time.Millisecond)
		}
	}
}

func interrupted() error {
	return &Error{Code: 1, Kind: "interrupted", Message: "interrotto prima della fine", Hint: "se una firma o una marca era già stata inviata, controllare l'esito prima di ripetere"}
}

func signalExitCode(s os.Signal) int {
	if s == syscall.SIGTERM {
		return 143
	}
	return 130
}

// stdoutError reports a failed write of the result. A reader that went away
// (`| head`) is not worth a message; anything else is.
func stdoutError(e error) error {
	if brokenPipe(e) {
		return &Error{Code: 1, Kind: "stdout_closed", Message: "stdout chiuso prima della fine del risultato"}
	}
	return &Error{Code: 1, Kind: "stdout", Message: "risultato non scritto su stdout"}
}

// onForcedExit registers work that must happen even when Main exits without
// waiting for the command, such as releasing the profile lock. The returned
// function deregisters it once the command did it itself.
func (c *CLI) onForcedExit(f func()) func() {
	c.cleanupMu.Lock()
	defer c.cleanupMu.Unlock()
	if c.cleanups == nil {
		c.cleanups = map[int]func(){}
	}
	c.cleanupID++
	id := c.cleanupID
	c.cleanups[id] = f
	return func() {
		c.cleanupMu.Lock()
		defer c.cleanupMu.Unlock()
		delete(c.cleanups, id)
	}
}

func (c *CLI) runCleanups() {
	c.cleanupMu.Lock()
	pending := c.cleanups
	c.cleanups = nil
	c.cleanupMu.Unlock()
	for _, f := range pending {
		f()
	}
}

// reportError prints a failure once with its final exit code. In machine
// mode a report already on stdout carries the failure, so stderr stays empty;
// otherwise stderr gets exactly one JSON error.
func (c *CLI) reportError(err error, code int) {
	if err == nil || errorKind(err) == "stdout_closed" {
		return
	}
	machine, color := c.printJSON, c.printErrColor
	if m := c.mode.Load(); m != nil {
		machine, color = m.json, m.errColor
	}
	if machine {
		if c.emitted.Load() {
			return
		}
		envelope := map[string]any{"schema_version": 1, "error": map[string]any{"kind": errorKind(err), "message": safeError(err), "hint": errorHint(err), "exit_code": code}}
		b, _ := json.Marshal(envelope)
		fmt.Fprintln(c.Err, string(b))
		return
	}
	fmt.Fprintln(c.Err, paint(color, ansiRed+ansiBold, "error:")+" "+safeError(err))
	if h := errorHint(err); h != "" {
		fmt.Fprintln(c.Err, paint(color, ansiDim, "hint:")+" "+h)
	}
}

// scanGlobalFlags reads --json and the color flags from the raw arguments,
// so they apply even when parsing fails later on another flag.
func (c *CLI) scanGlobalFlags(args []string) {
	// Before parsing, only the global flags are known to take a value.
	c.scanFlags(args, func(name string) bool {
		switch name {
		case "config", "profile", "output-dir", "color":
			return true
		}
		return false
	})
}

// scanFlags reads --json and the color flags from the raw arguments, skipping
// the value of every flag that takes one: in "--profile --json=false" the
// second word is the profile name, not a flag.
func (c *CLI) scanFlags(args []string, takesValue func(name string) bool) {
	mode := ""
	c.printJSON = false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a != "--color" && strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
			name := strings.TrimLeft(a, "-")
			if takesValue(name) {
				i++
				continue
			}
		}
		switch {
		case a == "--json":
			c.printJSON = true
		case strings.HasPrefix(a, "--json="):
			c.printJSON, _ = strconv.ParseBool(strings.TrimPrefix(a, "--json="))
		case a == "--no-color" || a == "--no-color=true":
			mode = "never"
		case a == "--color" && i+1 < len(args):
			mode = args[i+1]
			i++
		case strings.HasPrefix(a, "--color="):
			mode = strings.TrimPrefix(a, "--color=")
		}
	}
	c.setColors(mode)
	c.printErrColor = colorEnabled(mode, isTerminal(c.Err), os.Getenv)
}

func (c *CLI) setColors(mode string) {
	c.outColor = colorEnabled(mode, isTerminal(c.Out), os.Getenv)
}

// colorEnabled applies, first match wins: --color, NO_COLOR, FORCE_COLOR,
// TERM=dumb, then whether the stream is a terminal.
func colorEnabled(mode string, tty bool, getenv func(string) string) bool {
	switch mode {
	case "always":
		return true
	case "never":
		return false
	}
	if getenv("NO_COLOR") != "" {
		return false
	}
	if v := getenv("FORCE_COLOR"); v != "" {
		return v != "0"
	}
	if getenv("TERM") == "dumb" {
		return false
	}
	return tty
}

// canPrompt allows interactive input only with a terminal on stdin and
// stderr and nothing that asks for unattended use.
func canPrompt(inTTY, errTTY, noInput, machine bool, getenv func(string) string) bool {
	if noInput || machine || getenv("ARUBA_SIGN_NO_INPUT") != "" || getenv("CI") != "" {
		return false
	}
	return inTTY && errTTY
}

func (c *CLI) canPrompt() bool {
	return canPrompt(isTerminal(c.In), isTerminal(c.Err), c.NonInteractive, c.JSON, os.Getenv)
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

const (
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiReset  = "\x1b[0m"
)

func paint(on bool, style, s string) string {
	if !on {
		return s
	}
	return style + s + ansiReset
}
func (c *CLI) outPaint(style, s string) string { return paint(c.outColor, style, s) }

func outcomeStyle(outcome string) string {
	switch outcome {
	case "valid", "completed":
		return ansiGreen
	case "indeterminate", "planned", "not_attempted", "unknown":
		return ansiYellow
	}
	return ansiRed
}
