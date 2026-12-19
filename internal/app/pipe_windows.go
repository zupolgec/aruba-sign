package app

import (
	"errors"
	"syscall"
)

// ERROR_NO_DATA (232) is what a write to a pipe being closed returns.
func brokenPipe(e error) bool {
	return errors.Is(e, syscall.EPIPE) || errors.Is(e, syscall.ERROR_BROKEN_PIPE) || errors.Is(e, syscall.Errno(232))
}
