package main

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Open each component relative to an already opened directory, refusing
// even in-tree symlinks. os.Root.OpenFile resolves those links internally.
func openBlob(root *os.File, name string) (*os.File, error) {
	parent := root
	for i, part := range []string{"blobs", "sha256", name} {
		if part == "" || part == "." || part == ".." || strings.Contains(part, "/") {
			return nil, os.ErrInvalid
		}
		flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
		if i < 2 {
			flags |= syscall.O_DIRECTORY
		}
		fd, err := syscall.Openat(int(parent.Fd()), part, flags, 0)
		if err != nil {
			return nil, err
		}
		parent = os.NewFile(uintptr(fd), part)
		if flags&syscall.O_DIRECTORY != 0 {
			defer parent.Close()
		}
	}
	return parent, nil
}

func limited(cpu, memory string) bool {
	fields := strings.Fields(cpu)
	if len(fields) != 2 {
		return false
	}
	quota, e1 := strconv.ParseUint(fields[0], 10, 64)
	period, e2 := strconv.ParseUint(fields[1], 10, 64)
	limit, e3 := strconv.ParseUint(strings.TrimSpace(memory), 10, 64)
	return e1 == nil && e2 == nil && e3 == nil && quota > 0 && quota <= period/2 && limit > 0 && limit <= 128<<20
}

func restricted(status string) bool {
	required := map[string]uint64{"NoNewPrivs": 1, "Seccomp": 2, "CapInh": 0, "CapPrm": 0, "CapEff": 0, "CapBnd": 0, "CapAmb": 0}
	for line := range strings.SplitSeq(status, "\n") {
		key, s, _ := strings.Cut(line, ":")
		if want, ok := required[key]; ok {
			n, err := strconv.ParseUint(strings.TrimSpace(s), 16, 64)
			if err != nil || n != want {
				return false
			}
			delete(required, key)
		}
	}
	return len(required) == 0
}

func isolation() error {
	status, _ := os.ReadFile("/proc/self/status")
	if os.Geteuid() == 0 || !restricted(string(status)) {
		return errors.New("non-root, seccomp, no-new-privileges and zero capabilities required")
	}
	cpu, _ := os.ReadFile("/sys/fs/cgroup/cpu.max")
	memory, _ := os.ReadFile("/sys/fs/cgroup/memory.max")
	if !limited(string(cpu), string(memory)) {
		return errors.New("effective cgroup v2 CPU and memory limits required")
	}
	for _, path := range []string{"/", "/input"} {
		var stat syscall.Statfs_t
		const readOnly = 1 // Linux ST_RDONLY
		if syscall.Statfs(path, &stat) != nil || stat.Flags&readOnly == 0 {
			return errors.New("read-only root and input required")
		}
	}
	return nil
}
