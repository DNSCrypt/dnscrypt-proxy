//go:build !windows

package main

import (
	"errors"
	"syscall"
)

func isUDPMessageTooLongError(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}
