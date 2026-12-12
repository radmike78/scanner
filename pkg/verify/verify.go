package verify

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Command is one process invocation.
type Command struct {
	Name    string
	Args    []string
	Dir     string
	Timeout time.Duration
}

// Output is what an invocation produced.
type Output struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Combined is stdout and stderr together, which is what log analysis reads.
func (o Output) Combined() string { return strings.TrimSpace(o.Stdout + "\n" + o.Stderr) }

// Runner executes commands. The real one shells out to podman; tests supply a
// fake, which is why none of the logic in this package needs a container
// engine to be tested.
type Runner interface {
	Run(ctx context.Context, c Command) (Output, error)
}

// StepResult is one stage of the test.
type StepResult struct {
	Name     string `json:"name"`
	Detail   string `json:"detail,omitempty"`
	OK       bool   `json:"ok"`
	Skipped  bool   `json:"skipped,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
	Output   string `json:"output,omitempty"`
}

// VersionCheck records whether the package really changed inside the candidate.
// A build that quietly resolved to some other version is the most common way a
// fix test lies, so this is a step rather than an assumption.
type VersionCheck struct {
	Package  string `json:"package"`
	Want     string `json:"want"`
	Got      string `json:"got"`
	Verified bool   `json:"verified"`
}

// Result is everything the test found.
type Result struct {
	EvidenceID    string         `json:"evidence_id,omitempty"`
	FindingID     string         `json:"finding_id"`
	Image         string         `json:"image"`
	Containerfile string         `json:"containerfile"`
	Verdict       Verdict        `json:"verdict"`
	Headline      string         `json:"headline"`
	Steps         []StepResult   `json:"steps"`
	Versions      []VersionCheck `json:"versions,omitempty"`
	Symptoms      []Symptom      `json:"symptoms,omitempty"`
	Baseline      BaselineDiff   `json:"baseline"`
	Logs          string         `json:"logs,omitempty"`
	Duration      time.Duration  `json:"duration"`
}

const logTail = 4000

// Run builds the candidate, starts it unprivileged, exercises it and reports.
// workDir holds the generated Containerfile; it is the developer's to keep.
func Run(ctx context.Context, s Spec, r Runner, workDir string) (*Result, error) {
	if err := s.Normalize(); err != nil {
		return nil, err
	}
	started := time.Now()
	res := &Result{
		FindingID:     s.FindingID,
		Image:         s.Tag(),
		Containerfile: s.Containerfile(),
	}
	defer func() { res.Duration = time.Since(started) }()

	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, err
	}
	cfPath := filepath.Join(workDir, "Containerfile")
	if err := writePrivate(cfPath, []byte(res.Containerfile)); err != nil {
		return nil, err
	}
	res.step("Write Containerfile", cfPath, true, 0, "")

	// Preflight. Podman missing is not a failed fix; say so plainly.
	if out, err := r.Run(ctx, Command{Name: "podman", Args: []string{"--version"}, Timeout: 30 * time.Second}); err != nil || out.ExitCode != 0 {
		res.step("Check podman", "podman is required to build and run the candidate", false, out.ExitCode, out.Combined())
		res.finish(VerdictInconclusive, "podman is not available here, so the fix could not be tested")
		return res, nil
	}
	res.step("Check podman", "", true, 0, "")

	// Rootless, unless an administrator has said otherwise. This asks podman
	// itself rather than checking our own user ID, because podman can be
	// pointed at a rootful service from an unprivileged shell.
	if !s.AllowRootful {
		info, err := r.Run(ctx, Command{
			Name: "podman", Args: []string{"info", "--format", "{{.Host.Security.Rootless}}"},
			Timeout: 30 * time.Second,
		})
		rootless := err == nil && info.ExitCode == 0 && strings.TrimSpace(info.Stdout) == "true"
		if !rootless {
			detail := "podman is running rootful"
			if err != nil || info.ExitCode != 0 {
				detail = "could not confirm that podman is rootless"
			}
			res.step("Check podman is rootless", detail, false, info.ExitCode, info.Combined())
			res.finish(VerdictInconclusive, detail+": the build runs the image under test, and with rootful podman "+
				"its root is root on this machine. Run as an unprivileged user, or have an administrator "+
				"pass --allow-rootful-podman if that is a deliberate choice")
			return res, nil
		}
		res.step("Check podman is rootless", "", true, 0, "")
	}

	// Build.
	build, err := r.Run(ctx, Command{
		Name:    "podman",
		Args:    []string{"build", "--pull=newer", "--file", cfPath, "--tag", s.Tag(), workDir},
		Timeout: s.Timeout,
	})
	if err != nil || build.ExitCode < 0 || ctx.Err() != nil {
		res.interrupted("Build the candidate image", err)
		return res, nil
	}
	if build.ExitCode != 0 {
		res.step("Build the candidate image", "podman build", false, build.ExitCode, tail(build.Combined()))
		res.Symptoms = Scan(build.Combined())
		res.Logs = tail(build.Combined())
		if Attributed(res.Symptoms) {
			res.finish(VerdictIncompatible, "the candidate image could not be built with this fix applied")
		} else {
			res.finish(VerdictInconclusive, "the build failed for reasons that do not look related to the fix")
		}
		return res, nil
	}
	res.step("Build the candidate image", s.Tag(), true, 0, "")

	// Prove the package actually changed.
	for _, c := range s.Changes {
		if c.Kind != ChangePackage {
			continue
		}
		argv := versionCheck(c)
		if len(argv) == 0 {
			res.interrupted("Confirm package version", nil)
			return res, nil
		}
		// Override the application entrypoint so the query is actually run.
		args := append([]string{"run", "--rm", "--entrypoint=" + argv[0]}, safeRunFlags(s)...)
		args = append(args, s.Tag())
		out, err := r.Run(ctx, Command{
			Name:    "podman",
			Args:    append(args, argv[1:]...),
			Timeout: 2 * time.Minute,
		})
		if err != nil || out.ExitCode < 0 || ctx.Err() != nil {
			res.interrupted("Confirm package version", err)
			return res, nil
		}
		got := strings.TrimSpace(out.Stdout)
		ok := out.ExitCode == 0 && matchesVersion(c, got)
		res.Versions = append(res.Versions, VersionCheck{Package: c.Package, Want: c.To, Got: tail(got), Verified: ok})
		res.step(fmt.Sprintf("Confirm %s is %s", c.Package, c.To), "checked package manager output", ok, out.ExitCode, tail(out.Combined()))
		if !ok {
			res.finish(VerdictFailed, fmt.Sprintf("%s did not end up at %s in the built image, so nothing after this would mean anything", c.Package, c.To))
			return res, nil
		}
	}

	// Start it, unprivileged.
	// A per-run name avoids removing another worker's container. Cleanup also
	// runs if the client is interrupted after Podman created the container.
	name := "krino-fixtest-" + strings.ToLower(rand.Text())
	defer func() {
		cleanup, err := r.Run(context.WithoutCancel(ctx), Command{Name: "podman", Args: []string{"rm", "-f", "--ignore", name}, Timeout: time.Minute})
		if err != nil || cleanup.ExitCode != 0 {
			res.step("Remove test container", "check cleanup of "+name, false, cleanup.ExitCode, "")
			if res.Verdict == VerdictPass || res.Verdict == VerdictPassWithWarnings {
				res.finish(VerdictInconclusive, "test container cleanup could not be confirmed")
			}
		}
	}()
	runArgs := append([]string{"run", "--detach", "--name", name}, safeRunFlags(s)...)
	runArgs = append(runArgs, s.Tag())
	start, err := r.Run(ctx, Command{Name: "podman", Args: runArgs, Timeout: 2 * time.Minute})
	if err != nil || start.ExitCode < 0 || ctx.Err() != nil {
		res.interrupted("Start the container", err)
		return res, nil
	}
	if start.ExitCode != 0 {
		res.step("Start the container", "unprivileged, no added capabilities", false, start.ExitCode, tail(start.Combined()))
		res.Symptoms = Scan(start.Combined())
		res.Logs = tail(start.Combined())
		res.finish(verdictFor(res.Symptoms), "the candidate would not start")
		return res, nil
	}
	res.step("Start the container", "unprivileged: all capabilities dropped, no new privileges, read-only root", true, 0, "")
	// Give the entrypoint time to fall over.
	sleep(ctx, s.StartupGrace)
	state, err := r.Run(ctx, Command{
		Name:    "podman",
		Args:    []string{"inspect", "--format", "{{.State.Running}} {{.State.ExitCode}}", name},
		Timeout: time.Minute,
	})
	running, exitCode := parseState(state.Stdout)
	if err != nil || state.ExitCode != 0 || exitCode < 0 || ctx.Err() != nil {
		res.interrupted("Stay up", err)
		return res, nil
	}
	logs, err := r.Run(ctx, Command{Name: "podman", Args: []string{"logs", name}, Timeout: time.Minute})
	if err != nil || logs.ExitCode != 0 || ctx.Err() != nil {
		res.interrupted("Read startup logs", err)
		return res, nil
	}
	res.Logs = tail(logs.Combined())
	res.Symptoms = Scan(logs.Combined())

	if !running {
		res.step("Stay up", fmt.Sprintf("exited with code %d after %s", exitCode, s.StartupGrace), false, exitCode, res.Logs)
		res.finish(verdictFor(res.Symptoms), fmt.Sprintf("the candidate started and then exited with code %d", exitCode))
		return res, nil
	}
	res.step("Stay up", fmt.Sprintf("still running after %s", s.StartupGrace), true, 0, "")

	// Smoke test.
	if len(s.SmokeTest) > 0 {
		out, err := r.Run(ctx, Command{
			Name:    "podman",
			Args:    append([]string{"exec", name}, s.SmokeTest...),
			Timeout: s.Timeout,
		})
		if err != nil || out.ExitCode < 0 || ctx.Err() != nil {
			res.interrupted("Smoke test", err)
			return res, nil
		}
		ok := out.ExitCode == 0
		res.step("Smoke test", "candidate self-test", ok, out.ExitCode, tail(out.Combined()))
		res.Symptoms = append(res.Symptoms, Scan(out.Combined())...)
		if !ok {
			res.finish(verdictFor(res.Symptoms), "the smoke test failed against the candidate")
			return res, nil
		}
	} else {
		res.stepSkipped("Smoke test", "none provided: this run proves the image builds, the package changed and the entrypoint survives startup, and nothing more")
	}

	// Compare with what the agent recorded for the image being replaced.
	var observed Baseline
	observable := false
	if s.Baseline != nil {
		observed, observable = observe(ctx, r, name)
	}
	if ctx.Err() != nil {
		res.interrupted("Compare against the runtime baseline", ctx.Err())
		return res, nil
	}
	res.Baseline = CompareBaseline(s.Baseline, observed)
	switch {
	case s.Baseline == nil:
		res.stepSkipped("Compare against the runtime baseline", "no baseline recorded for this workload")
	case !observable:
		res.Baseline.Comparable = false
		res.interrupted("Compare against the runtime baseline", nil)
		return res, nil
	default:
		res.step("Compare against the runtime baseline", res.Baseline.Summary(), res.Baseline.Empty(), 0, "")
	}

	switch {
	case Attributed(res.Symptoms):
		res.finish(VerdictPassWithWarnings, "the candidate ran, but its output contains something worth reading before merging")
	case s.Baseline != nil && res.Baseline.Comparable && !res.Baseline.Empty():
		res.finish(VerdictPassWithWarnings, "the candidate ran, but it did not behave like the image it replaces")
	case len(s.SmokeTest) == 0:
		res.finish(VerdictPassWithWarnings, "the candidate builds, carries the fixed version and starts cleanly — no smoke test was given, so that is all this proves")
	default:
		res.finish(VerdictPass, "the candidate builds, carries the fixed version, starts cleanly and passed its smoke test")
	}
	return res, nil
}

// safeRunFlags are the constraints every candidate container runs under. The
// image contains software that was changed seconds ago and has not been
// reviewed; it gets no capabilities, no privilege escalation, no host mounts,
// no network unless asked, and hard resource limits.
func safeRunFlags(s Spec) []string {
	flags := []string{
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--read-only",
		"--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m",
		"--memory=" + s.Limits.Memory,
		"--cpus=" + s.Limits.CPUs,
		"--pids-limit=" + strconv.Itoa(s.Limits.PIDs),
	}
	if !s.Network {
		flags = append(flags, "--network=none")
	}
	if s.User != "" {
		flags = append(flags, "--user="+s.User)
	}
	return flags
}

// observe reads the candidate's own behaviour from inside: which executables
// are running, which shared objects are mapped, which ports are listening. It
// is the same shape of data the agent records, so the two can be compared.
func observe(ctx context.Context, r Runner, name string) (Baseline, bool) {
	script := `for p in /proc/[0-9]*; do readlink "$p/exe" 2>/dev/null; done; ` +
		`cat /proc/[0-9]*/maps 2>/dev/null | awk '{print $6}' | grep '\.so' | sort -u; ` +
		`cat /proc/net/tcp /proc/net/tcp6 2>/dev/null`
	out, err := r.Run(ctx, Command{Name: "podman", Args: []string{"exec", name, "sh", "-c", script}, Timeout: time.Minute})
	if err != nil || out.ExitCode != 0 {
		return Baseline{}, false
	}
	var b Baseline
	seenExe, seenLib := map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(out.Stdout, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.Contains(line, ".so"):
			if strings.HasPrefix(line, "/") && !seenLib[line] {
				seenLib[line] = true
				b.Libraries = append(b.Libraries, line)
			}
		case strings.HasPrefix(line, "/"):
			if !seenExe[line] {
				seenExe[line] = true
				b.Executables = append(b.Executables, line)
			}
		default:
			if p, ok := listenPort(line); ok {
				b.ListenPorts = append(b.ListenPorts, p)
			}
		}
	}
	b.ListenPorts = sortedPorts(dedupePorts(b.ListenPorts))
	return b, len(b.Executables)+len(b.Libraries)+len(b.ListenPorts) > 0
}

// listenPort parses one /proc/net/tcp row, keeping only sockets in state 0A
// (LISTEN). The local address column is hex, address:port.
func listenPort(line string) (int, bool) {
	f := strings.Fields(line)
	if len(f) < 4 || f[3] != "0A" {
		return 0, false
	}
	parts := strings.Split(f[1], ":")
	if len(parts) != 2 {
		return 0, false
	}
	n, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

func dedupePorts(in []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func verdictFor(symptoms []Symptom) Verdict {
	if Attributed(symptoms) {
		return VerdictIncompatible
	}
	return VerdictFailed
}

func parseState(s string) (bool, int) {
	f := strings.Fields(strings.TrimSpace(s))
	if len(f) != 2 || (f[0] != "true" && f[0] != "false") {
		return false, -1
	}
	running := f[0] == "true"
	code, err := strconv.Atoi(f[1])
	if err != nil || code < 0 || code > 255 || (running && code != 0) {
		return false, -1
	}
	return running, code
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func tail(s string) string {
	if len(s) <= logTail {
		return s
	}
	return "…" + s[len(s)-logTail:]
}

func (r *Result) interrupted(stage string, err error) {
	detail := "could not obtain valid Podman evidence"
	switch err {
	case errOutputLimit:
		detail = errOutputLimit.Error()
	case context.DeadlineExceeded:
		detail = "command timed out"
	case context.Canceled:
		detail = "command cancelled"
	}
	r.step(stage, detail, false, -1, "")
	r.finish(VerdictInconclusive, stage+" — "+detail)
}

func (r *Result) step(name, detail string, ok bool, code int, output string) {
	r.Steps = append(r.Steps, StepResult{Name: name, Detail: detail, OK: ok, ExitCode: code, Output: output})
}

func (r *Result) stepSkipped(name, detail string) {
	r.Steps = append(r.Steps, StepResult{Name: name, Detail: detail, Skipped: true})
}

func (r *Result) finish(v Verdict, headline string) {
	r.Verdict = v
	r.Headline = headline
}
