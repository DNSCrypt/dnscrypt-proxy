//go:build !windows

package main

import (
	"flag"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/jedisct1/dlog"
	"golang.org/x/sys/unix"
)

func (proxy *Proxy) dropPrivilege(userStr string, configFile string, fds []*os.File) {
	if os.Geteuid() != 0 {
		dlog.Fatal("Root privileges are required in order to switch to a different user. Maybe try again with 'sudo'")
	}
	userInfo, err := user.Lookup(userStr)

	if err != nil {
		uid, err2 := strconv.Atoi(userStr)
		if err2 != nil || uid <= 0 {
			dlog.Fatalf(
				"Unable to retrieve any information about user [%s]: [%s] - Remove the user_name directive from the configuration file in order to avoid identity switch",
				userStr,
				err,
			)
		}
		dlog.Warnf(
			"Unable to retrieve any information about user [%s]: [%s] - Switching to user id [%v] with the same group id, as [%v] looks like a user id. But you should remove or fix the user_name directive in the configuration file if possible",
			userStr,
			err,
			uid,
			uid,
		)
		userInfo = &user.User{Uid: userStr, Gid: userStr}
	}
	uid, err := strconv.Atoi(userInfo.Uid)
	if err != nil || uid <= 0 {
		dlog.Fatalf("Invalid target user id [%s] for user [%s]", userInfo.Uid, userStr)
	}
	gid, err := strconv.Atoi(userInfo.Gid)
	if err != nil || gid < 0 {
		dlog.Fatalf("Invalid target group id [%s] for user [%s]", userInfo.Gid, userStr)
	}
	path, err := resolveSelfExecutablePath(os.Args[0])
	if err != nil {
		dlog.Fatalf("Unable to get the path to the dnscrypt-proxy executable file: [%s]", err)
	}

	args := buildChildExecArgs(os.Args, configFile)

	dlog.Notice("Dropping privileges")

	runtime.LockOSThread()
	if err := syscall.Setgroups([]int{}); err != nil {
		dlog.Fatalf("Unable to drop additional groups: [%s]", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		dlog.Fatalf("Unable to drop group privileges: [%s]", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		dlog.Fatalf("Unable to drop user privileges: [%s]", err)
	}
	for i, fd := range fds {
		if fd.Fd() >= InheritedDescriptorsBase {
			dlog.Fatal("Duplicated file descriptors are above base")
		}
		if err := unix.Dup2(int(fd.Fd()), int(InheritedDescriptorsBase+uintptr(i))); err != nil {
			dlog.Fatalf("Unable to clone file descriptor: [%s]", err)
		}
		if _, err := unix.FcntlInt(fd.Fd(), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			dlog.Fatalf("Unable to set the close on exec flag: [%s]", err)
		}
	}
	err = unix.Exec(path, args, os.Environ())
	dlog.Fatalf("Unable to reexecute [%s]: [%s]", path, err)
	os.Exit(1)
}

func resolveSelfExecutablePath(argv0 string) (string, error) {
	if path, err := os.Executable(); err == nil {
		return path, nil
	}
	execPath, err := exec.LookPath(argv0)
	if err != nil {
		return "", err
	}
	return filepath.Abs(execPath)
}

func isBoolCommandFlag(name string) bool {
	f := flag.CommandLine.Lookup(name)
	if f == nil {
		return true
	}
	bf, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && bf.IsBoolFlag()
}

func buildChildExecArgs(origArgs []string, configFile string) []string {
	var flagArgs []string
	var restArgs []string
	if len(origArgs) > 0 {
		flagArgs = append(flagArgs, origArgs[0])
	}
	for i := 1; i < len(origArgs); i++ {
		arg := origArgs[i]
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			restArgs = origArgs[i:]
			break
		}
		trimmed := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
		name, _, hasEq := strings.Cut(trimmed, "=")
		if name == "config" {
			if !hasEq && i+1 < len(origArgs) {
				i++
			}
			continue
		}
		if name == "child" {
			continue
		}
		flagArgs = append(flagArgs, arg)
		if !hasEq && !isBoolCommandFlag(name) && i+1 < len(origArgs) {
			i++
			flagArgs = append(flagArgs, origArgs[i])
		}
	}
	if len(configFile) > 0 {
		flagArgs = append(flagArgs, "-config", configFile)
	}
	flagArgs = append(flagArgs, "-child")
	return append(flagArgs, restArgs...)
}
