//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	prSetNoNewPrivs   = 38
	prSetSeccomp      = 22
	seccompModeFilter = 2
	fdShelf           = 100 // opened files wait above the fds they move to
)

func nativeArch() (uint32, bool, error) {
	switch runtime.GOARCH {
	case "amd64":
		return 0xC000003E, true, nil
	case "arm64":
		return 0xC00000B7, false, nil
	}
	return 0, false, errors.New("unsupported architecture")
}

func launch(args []string) error {
	spec, err := parseLaunch(args)
	if err != nil {
		return err
	}
	syscall.Umask(0o077)
	if err := manifest(spec.release); err != nil {
		return err
	}
	// OpenFile: open as the starting user, park the fds high and close-on-exec.
	shelved := make([]int, 0, len(spec.paths))
	for _, p := range spec.paths {
		fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open %s: %w", p, err)
		}
		high, err := fcntlDup(fd, fdShelf)
		syscall.Close(fd)
		if err != nil {
			return err
		}
		shelved = append(shelved, high)
	}
	if spec.uid >= 0 {
		if err := syscall.Setgroups(spec.groups); err != nil {
			return fmt.Errorf("setgroups: %w", err)
		}
		if err := syscall.Setgid(spec.gid); err != nil {
			return fmt.Errorf("setgid: %w", err)
		}
		if err := syscall.Setuid(spec.uid); err != nil {
			return fmt.Errorf("setuid: %w", err)
		}
	}
	if root() {
		return errors.New("launch: refusing to run the service as root")
	}
	runtime.LockOSThread() // the filter and exec must happen on the same thread
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %w", e)
	}
	arch, x32, err := nativeArch()
	if err != nil {
		return err
	}
	insns := socketFilter(arch, x32, []uint32{syscall.SYS_SOCKET, syscall.SYS_SOCKETPAIR}, spec.families)
	filter := make([]syscall.SockFilter, len(insns))
	for i, in := range insns {
		filter[i] = syscall.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetSeccomp, seccompModeFilter, uintptr(unsafe.Pointer(&prog))); e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	for i, fd := range shelved {
		if err := syscall.Dup3(fd, 3+i, 0); err != nil {
			return fmt.Errorf("dup: %w", err)
		}
	}
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	if spec.state != "" {
		env = append(env, "STATE_DIRECTORY="+spec.state)
	}
	if len(spec.names) > 0 {
		env = append(env,
			"LISTEN_FDS="+strconv.Itoa(len(spec.names)),
			"LISTEN_FDNAMES="+strings.Join(spec.names, ":"),
			"LISTEN_PID="+strconv.Itoa(os.Getpid()))
	}
	if err := syscall.Chdir(spec.release); err != nil {
		return fmt.Errorf("chdir: %w", err)
	}
	return syscall.Exec(spec.command[0], spec.command, env)
}

// root reports any root id: real, effective, group or supplementary group.
func root() bool {
	groups, err := os.Getgroups()
	if err != nil || os.Getuid() == 0 || os.Geteuid() == 0 || os.Getgid() == 0 || os.Getegid() == 0 {
		return true
	}
	for _, g := range groups {
		if g == 0 {
			return true
		}
	}
	return false
}

func fcntlDup(fd, min int) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, uintptr(min))
	if e != 0 {
		return 0, fmt.Errorf("dup: %w", e)
	}
	return int(r), nil
}
