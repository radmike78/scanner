package verify

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/child"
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

// Limit each stream independently. Never interpret truncated bytes as proof.
const streamLimit = 1 << 20

var errOutputLimit = errors.New("podman output exceeded the 1 MiB per-stream limit")

type boundedOutput struct {
	data     strings.Builder
	cancel   context.CancelFunc
	exceeded bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > streamLimit-b.data.Len() {
		b.exceeded = true
		b.cancel()
		return 0, errOutputLimit
	}
	return b.data.Write(p)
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

	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Minute
	}
	ctx, stop := context.WithTimeout(ctx, c.Timeout)
	defer stop()
	path, err := child.Resolve(name)
	if err != nil {
		return Output{ExitCode: -1}, err
	}
	cmd := exec.CommandContext(ctx, path, c.Args...) // #nosec G204 -- Resolved administrator binary, typed Podman argv and bounded streams. TestBoundedCommand.
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = c.Dir
	if p.Env != nil {
		cmd.Env = p.Env
	}
	stdout, stderr := boundedOutput{cancel: stop}, boundedOutput{cancel: stop}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	if stdout.exceeded || stderr.exceeded {
		return Output{ExitCode: -1}, errOutputLimit
	}
	if ctx.Err() != nil {
		return Output{ExitCode: -1}, ctx.Err()
	}
	out := Output{Stdout: stdout.data.String(), Stderr: stderr.data.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return out, nil
	case errors.As(err, &ee):
		// A non-zero exit is data, not an error: a failing build is exactly
		// what this package exists to report on.
		out.ExitCode = ee.ExitCode()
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
