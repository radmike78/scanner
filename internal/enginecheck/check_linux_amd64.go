package enginecheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Keep the bytes we actually authenticated. Reopening the pathname for exec
// would allow a concurrent replacement between validation and startup.
func (p *probe) load(ctx context.Context, dir string) string {
	if p.image != nil {
		return ""
	}
	path := filepath.Join(dir, p.spec.name)
	flags := os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW
	if p.spec.name == "krino" {
		path = "/proc/self/exe"
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(path, flags, 0) // #nosec G304 -- Fixed tool basenames with O_NOFOLLOW and pinned digest, or /proc/self/exe.
	if errors.Is(err, os.ErrNotExist) {
		return "unavailable"
	}
	if err != nil {
		return "unreadable"
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() <= 0 || info.Size() > maxToolMiB<<20 || (p.spec.size != 0 && info.Size() != p.spec.size) {
		return "invalid_executable"
	}
	data := make([]byte, info.Size())
	hash := sha256.New()
	for pos := 0; pos < len(data); {
		if ctx.Err() != nil {
			return "cancelled"
		}
		part := data[pos:min(pos+128*1024, len(data))]
		if _, err := io.ReadFull(f, part); err != nil {
			return "unreadable"
		}
		hash.Write(part)
		pos += len(part)
	}
	digest := fmt.Sprintf("%x", hash.Sum(nil))
	if p.spec.digest != "" && digest != p.spec.digest {
		return "digest_mismatch"
	}
	p.image, p.hash = data, digest
	return ""
}

const outputLimit = 8192

type output struct {
	buf      bytes.Buffer
	exceeded bool
	stop     context.CancelFunc
}

func (o *output) Write(b []byte) (int, error) {
	if len(b) > outputLimit-o.buf.Len() {
		o.exceeded = true
		o.stop()
		return 0, errors.New("diagnostic output exceeded limit")
	}
	return o.buf.Write(b)
}

func matches(t tool, b []byte) bool {
	text := strings.TrimSpace(string(b))
	switch t.name {
	case "krino":
		return text == t.version
	case "trivy":
		return text == "Version: "+t.version
	case "clairctl":
		return text == "clairctl version v"+t.version+" (claircore v1.5.48)"
	case "grype":
		lines := strings.Split(text, "\n")
		return len(lines) >= 2 && strings.Join(strings.Fields(lines[0]), " ") == "Application: grype" && strings.Join(strings.Fields(lines[1]), " ") == "Version: "+t.version
	}
	return false
}

func checkVersion(ctx context.Context, o Options, p *probe, r *Result) string {
	r.Cached = p.image != nil
	if status := p.load(ctx, o.Dir); status != "" {
		return status
	}
	r.SHA256 = p.hash
	// No path from the tools directory is mounted. Bubblewrap consumes
	// the verified bytes on stdin and creates a private read-only executable.
	name := p.spec.name
	argv := []string{"--as=" + strconv.Itoa(addressMiB<<20), "--cpu=" + strconv.Itoa(o.CPUSeconds), "--fsize=" + strconv.Itoa(maxToolMiB<<20), "--", "/usr/bin/bwrap",
		"--unshare-user", "--unshare-pid", "--unshare-uts", "--unshare-ipc", "--unshare-net", "--disable-userns",
		"--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL",
		"--perms", "0500", "--ro-bind-data", "0", "/" + name,
		"--size", strconv.Itoa(scratchMiB << 20), "--tmpfs", "/tmp", "--proc", "/proc", "--dev-bind", "/dev/null", "/dev/null",
		"--setenv", "HOME", "/tmp", "--setenv", "GOMAXPROCS", "1",
	}
	if name == "clairctl" || name == "krino" {
		// The official Clairctl build and CGO-enabled development builds of
		// Krino require the Debian amd64 glibc loader and these libraries.
		for _, lib := range []string{"/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/libc.so.6", "/lib/x86_64-linux-gnu/libresolv.so.2", "/lib/x86_64-linux-gnu/libpthread.so.0"} {
			argv = append(argv, "--ro-bind", lib, lib)
		}
	}
	arg := "--version"
	if name == "krino" || name == "grype" {
		arg = "version"
	}
	argv = append(argv, "--remount-ro", "/", "/"+name, arg)
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(child, "/usr/bin/prlimit", argv...) // #nosec G204 -- Fixed prlimit and bwrap, verified executable bytes on stdin, no shell.
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C"}
	cmd.Stdin = bytes.NewReader(p.image)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	stdout, stderr := &output{stop: cancel}, &output{stop: cancel}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	if stdout.exceeded || stderr.exceeded {
		return "output_limit"
	}
	if err != nil {
		if cmd.ProcessState == nil || bytes.HasPrefix(stderr.buf.Bytes(), []byte("bwrap:")) || bytes.HasPrefix(stderr.buf.Bytes(), []byte("prlimit:")) {
			return "isolation_failed"
		}
		return "failed"
	}
	if !matches(p.spec, stdout.buf.Bytes()) {
		return "version_mismatch"
	}
	r.Version = p.spec.version
	return "version_verified"
}

// cgroup v2 limits may be tighter than the operator's ceiling, especially
// when GOMAXPROCS was set explicitly. Missing files leave the policy intact.
func applyHostLimits(o *Options) {
	cpu, _ := os.ReadFile("/sys/fs/cgroup/cpu.max")
	memory, _ := os.ReadFile("/sys/fs/cgroup/memory.max")
	boundByQuota(o, string(cpu), string(memory))
}

func boundByQuota(o *Options, cpu, memory string) {
	fields := strings.Fields(cpu)
	if len(fields) == 2 {
		quota, e1 := strconv.ParseInt(fields[0], 10, 63)
		period, e2 := strconv.ParseInt(fields[1], 10, 63)
		if e1 == nil && e2 == nil && period > 0 && quota >= 0 {
			o.Parallel = min(o.Parallel, max(1, int(quota/period)))
		}
	}
	if limit, err := strconv.ParseUint(strings.TrimSpace(memory), 10, 63); err == nil {
		o.MemoryMiB = min(o.MemoryMiB, int(limit>>20))
	}
}
