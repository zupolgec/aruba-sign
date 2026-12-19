//go:build !windows

package app

import (
	"errors"
	"syscall"
)

func brokenPipe(e error) bool { return errors.Is(e, syscall.EPIPE) }
