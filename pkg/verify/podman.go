package verify

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// Podman runs commands through the podman CLI. It is the only container engine
// this package uses: no daemon, no socket, rootless by default, and identical
// behaviour on a laptop and inside an unprivileged CI pod.
type Podman struct {
	// Binary defaults to "podman".
	Binary string
	// Env, when set, replaces the environment for each invocation.
	Env []string
}

// Run executes one command.
func (p Podman) Run(ctx context.Context, c Command) (Output, error) {
	// Nothing but podman is ever executed from this package. A caller routing
	// another binary through it is a bug, not a configuration option.
	if c.Name != "podman" {
		return Output{}, errors.New("verify: only podman may be executed, got " + c.Name)
	}
	name := "podman"
	if p.Binary != "" {
		name = p.Binary
	}

	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, name, c.Args...)
	cmd.Dir = c.Dir
	if p.Env != nil {
		cmd.Env = p.Env
	}
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	out := Output{Stdout: stdout.String(), Stderr: stderr.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return out, nil
	case errors.As(err, &ee):
		// A non-zero exit is data, not an error: a failing build is exactly
		// what this package exists to report on.
		out.ExitCode = ee.ExitCode()
		return out, nil
	case ctx.Err() != nil:
		out.ExitCode = -1
		out.Stderr += "\ntimed out after " + c.Timeout.String()
		return out, nil
	default:
		return out, err
	}
}

// Available reports whether podman can be executed at all, so a caller can say
// "podman is not installed" instead of reporting a failed fix.
func (p Podman) Available(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := p.Run(ctx, Command{Name: "podman", Args: []string{"--version"}})
	return err == nil && out.ExitCode == 0
}
