//go:build windows

package main

import (
	"errors"
	"syscall"
)

const wsaEMSGSIZE = syscall.Errno(10040)

func isUDPMessageTooLongError(err error) bool {
	return errors.Is(err, wsaEMSGSIZE)
}
