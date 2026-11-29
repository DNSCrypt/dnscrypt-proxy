package main

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/dchest/safefile"
)

var (
	pidFile        = flag.String("pidfile", "", "Store the PID into a file")
	pidFileMu      sync.Mutex
	pidFileCreated bool
	pidFileStopped bool
)

func PidFileCreate() error {
	if pidFile == nil || len(*pidFile) == 0 {
		return nil
	}
	pidFileMu.Lock()
	defer pidFileMu.Unlock()
	if pidFileStopped {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(*pidFile), 0o755); err != nil {
		return err
	}
	if err := safefile.WriteFile(*pidFile, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		return err
	}
	pidFileCreated = true
	return nil
}

func PidFileRemove() error {
	if pidFile == nil || len(*pidFile) == 0 {
		return nil
	}
	pidFileMu.Lock()
	defer pidFileMu.Unlock()
	pidFileStopped = true
	if !pidFileCreated {
		return nil
	}
	pidFileCreated = false
	return os.Remove(*pidFile)
}
