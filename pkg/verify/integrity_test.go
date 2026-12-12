package verify

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSimilarVersionCannotPass(t *testing.T) {
	s := spec()
	s.SmokeTest = []string{"selftest"}
	f := &fake{responses: healthy()}
	f.responses["podman run"] = Output{Stdout: "3.0.7-19.el90"}
	result, err := Run(context.Background(), s, f, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if result.Verdict != VerdictFailed || f.called("--detach") {
		t.Fatalf("similar version allowed startup, verdict %s", result.Verdict)
	}
}

func TestRunnerFailureIsInconclusive(t *testing.T) {
	for _, stage := range []string{"logs", "rm", "exec"} {
		t.Run(stage, func(t *testing.T) {
			s := spec()
			s.Baseline = &Baseline{Executables: []string{"/app/service"}}
			f := &fake{responses: healthy()}
			result, err := Run(context.Background(), s, brokenRunner{f, stage}, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if result.Verdict != VerdictInconclusive {
				t.Errorf("%s failure yielded %s", stage, result.Verdict)
			}
		})
	}
}

func TestNegativeTimeouts(t *testing.T) {
	for _, duration := range []string{"startup", "command"} {
		s := spec()
		if duration == "startup" {
			s.StartupGrace = -time.Second
		} else {
			s.Timeout = -time.Second
		}
		if s.Normalize() == nil {
			t.Error("accepted negative duration", duration)
		}
	}
}

func TestExactPackageEvidence(t *testing.T) {
	for _, tc := range []struct {
		manager                  Manager
		name, version, good, bad string
	}{
		{ManagerDNF, "parser", "1-2", "1-2\n", "1-2\n1-20"},
		{ManagerYUM, "parser", "1:2-3", "1:2-3", "2-3"},
		{ManagerMicroDNF, "parser", "1-2", "1-2", "version 1-2"},
		{ManagerAPT, "parser", "1.2", "installed 1.2", "config-files 1.2"},
		{ManagerAPK, "parser", "1.2-r0", "parser-1.2-r0", "other-parser-1.2-r0"},
		{ManagerGem, "parser", "1.2", "parser (1.2)", "parser (1.2, 1.0)"},
		{ManagerPip, "example_pkg", "1.2", "Name: Example-Pkg\nVersion: 1.2\nSummary: sample", "Name: example_pkg\nVersion: 1.20\nSummary: 1.2"},
		{ManagerPip, "parser", "1.2", "Name: parser\nVersion: 1.2", "Name: parser\nVersion: 1.2\nVersion: 1.2"},
		{ManagerNPM, "@app/parser", "1.2.0", `{"dependencies":{"@app/parser":{"version":"1.2.0"}}}`, `{"version":"1.2.0","dependencies":{"@app/parser":{"version":"1.2.1"}}}`},
		{ManagerNPM, "parser", "1.2.0", `{"dependencies":{"parser":{"version":"1.2.0"}}}`, `{"dependencies":{"parser":{"version":"1.2.0","invalid":"bad"}}}`},
	} {
		c := Change{Kind: ChangePackage, Manager: tc.manager, Package: tc.name, To: tc.version}
		if !matchesVersion(c, tc.good) || matchesVersion(c, tc.bad) || matchesVersion(c, "") {
			t.Error("unexpected version result", tc)
		}
	}
}

func TestVersionQueryBypassesImageEntrypoint(t *testing.T) {
	f := &fake{responses: healthy()}
	res, err := Run(context.Background(), spec(), f, t.TempDir())
	if err != nil || !f.called("--entrypoint=rpm") || !res.Versions[0].Verified {
		t.Fatalf("expected package query: %v %v", err, f.calls)
	}
}

func TestCommandFixture(t *testing.T) {
	switch os.Getenv("KRINO_TEST_SUBPROCESS") {
	case "stdout":
		os.Stdout.Write(make([]byte, streamLimit+1))
	case "stderr":
		os.Stderr.Write(make([]byte, streamLimit+1))
	case "sleep":
		time.Sleep(30 * time.Second)
	case "nonzero":
		os.Exit(13)
	default:
		return
	}
	os.Exit(0)
}

func TestBoundedCommand(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode string
		want error
		code int
	}{
		{"stdout", errOutputLimit, -1}, {"stderr", errOutputLimit, -1},
		{"sleep", context.DeadlineExceeded, -1}, {"nonzero", nil, 13},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p := Podman{Binary: binary, Env: append(os.Environ(), "KRINO_TEST_SUBPROCESS="+tc.mode)}
			c := Command{Name: "podman", Args: []string{"-test.run=^TestCommandFixture$"}, Timeout: 10 * time.Second}
			if tc.mode == "sleep" {
				c.Timeout = 100 * time.Millisecond
			}
			out, err := p.Run(context.Background(), c)
			if !errors.Is(err, tc.want) || out.ExitCode != tc.code || out.Combined() != "" {
				t.Fatalf("got status %d, error %v, output bytes %d", out.ExitCode, err, len(out.Combined()))
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := (Podman{Binary: binary}).Run(ctx, Command{Name: "podman", Args: []string{"-test.run=^TestCommandFixture$"}})
	if !errors.Is(err, context.Canceled) || out.ExitCode != -1 {
		t.Fatal(out.ExitCode, err)
	}
}

func TestRenderOmitsRawProcessOutput(t *testing.T) {
	var out strings.Builder
	result := &Result{Verdict: VerdictFailed, Logs: "private-log", Symptoms: []Symptom{{Evidence: "private-log", Meaning: "missing library"}}}
	if err := WriteText(&out, result); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "private-log") || !strings.Contains(out.String(), "missing library") || !strings.Contains(out.String(), "Do not apply") {
		t.Fatal(out.String())
	}
}
