// Package child bounds output from explicitly trusted verification and identity programs.
package child

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const maxOutput = 1 << 20

// Resolve uses an absolute path or a single name in an administrator-managed
// PATH. A workload directory must never participate in executable selection.
func Resolve(name string) (string, error) {
	if !filepath.IsAbs(name) && name != filepath.Base(name) {
		return "", errors.New("relative program path")
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("untrusted program search path")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Clean(path) != path || !trustedPath(path) || !trustedPath(resolved) {
		return "", errors.New("untrusted executable location")
	}
	if !filepath.IsAbs(name) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", errors.New("unknown working directory")
		}
		cwd, err = filepath.EvalSymlinks(cwd)
		if err != nil || cwd == filepath.Dir(path) || cwd == filepath.Dir(resolved) {
			return "", errors.New("working directory on executable path")
		}
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return "", errors.New("unsafe program permissions")
	}
	return resolved, nil
}

type stream struct {
	buf      bytes.Buffer
	cancel   context.CancelFunc
	overflow bool
	limit    int
}

func (s *stream) Write(p []byte) (int, error) {
	if len(p) > s.limit-s.buf.Len() {
		s.overflow = true
		s.cancel()
		return 0, errors.New("child output limit")
	}
	return s.buf.Write(p)
}

// Capture never returns partial output or stderr on failure.
func Capture(parent context.Context, name string, args, env []string) ([]byte, error) {
	return capture(parent, name, args, env, nil, maxOutput, time.Minute)
}

// Exchange passes a small private message through stdin, outside argv and
// environment. Both reply streams have a tighter bound than Capture.
func Exchange(parent context.Context, name string, args, env []string, input []byte) ([]byte, error) {
	if len(input) == 0 || len(input) > 1024 {
		return nil, errors.New("invalid child request length")
	}
	return capture(parent, name, args, env, input, 4096, time.Minute)
}

func capture(parent context.Context, name string, args, env []string, input []byte, limit int, timeout time.Duration) ([]byte, error) {
	path, err := Resolve(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- Trusted program and directory checks on Linux, separate argv, bounded streams and deadline.
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second
	stdout, stderr := stream{cancel: cancel, limit: limit}, stream{cancel: cancel, limit: limit}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if stdout.overflow || stderr.overflow {
		return nil, errors.New("child output limit")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.New("trusted program failed")
	}
	return stdout.buf.Bytes(), nil
}

// GuestPodman permits a longer, still bounded exchange only for the local VM worker.
func GuestPodman(ctx context.Context, args, env []string, input []byte) ([]byte, error) {
	if len(input) == 0 || len(input) > 1024 {
		return nil, errors.New("invalid guest request length")
	}
	return capture(ctx, "/usr/bin/podman", args, env, input, 4096, 23*time.Minute)
}
