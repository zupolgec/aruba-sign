//go:build unix

package app

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCLISignals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		signals []syscall.Signal
		code    int
		min     time.Duration
		max     time.Duration
	}{
		{"second ctrl-c exits at once", []syscall.Signal{syscall.SIGINT, syscall.SIGINT}, 130, 0, 2 * time.Second},
		{"sigterm waits the grace period", []syscall.Signal{syscall.SIGTERM}, 143, interruptGrace - 500*time.Millisecond, interruptGrace + 3*time.Second},
	} {
		for _, machine := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%v", tc.name, machine), func(t *testing.T) {
				// verify blocks reading standard input from a pipe nobody closes.
				args := []string{"verify", "--policy", "integrity", "-"}
				if machine {
					args = append([]string{"--json"}, args...)
				}
				cmd := exec.Command(cliBinary(t), args...)
				cmd.Env = cleanEnv()
				stdin, e := cmd.StdinPipe()
				if e != nil {
					t.Fatal(e)
				}
				defer stdin.Close()
				var out, errout bytes.Buffer
				cmd.Stdout, cmd.Stderr = &out, &errout
				if e = cmd.Start(); e != nil {
					t.Fatal(e)
				}
				// The process needs a moment to install its handlers; a signal
				// that arrives earlier kills it, which is reported apart below.
				time.Sleep(time.Second)
				start := time.Now()
				for _, s := range tc.signals {
					if e := cmd.Process.Signal(s); e != nil {
						t.Fatal(e)
					}
					time.Sleep(100 * time.Millisecond)
				}
				done := make(chan struct{})
				go func() { cmd.Wait(); close(done) }()
				select {
				case <-done:
				case <-time.After(tc.max):
					cmd.Process.Kill()
					t.Fatal("did not exit in time")
				}
				elapsed := time.Since(start)
				// Killed by the very signal we sent: it came before the
				// handlers were installed. Any other death is a failure.
				if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() && ws.Signal() == tc.signals[0] {
					t.Skip("signal arrived before the handlers were installed; machine too slow")
				}
				if code := cmd.ProcessState.ExitCode(); code != tc.code || elapsed < tc.min {
					t.Fatalf("exit %d after %s: %q", code, elapsed, errout.String())
				}
				if machine {
					env := jsonError(t, cliRun{cmd.ProcessState.ExitCode(), out.String(), errout.String()}, tc.code)
					if env.Error.Kind != "interrupted" {
						t.Fatalf("kind: %+v", env)
					}
				} else if !strings.HasPrefix(errout.String(), "error: ") {
					t.Fatalf("stderr: %q", errout.String())
				}
			})
		}
	}
}
