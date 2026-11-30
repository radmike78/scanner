package verify

import (
	"context"
	"strings"
	"testing"
)

// Building runs the image under test. Under rootful podman that code runs as
// root on the machine, so it is refused unless an administrator opts in.
func TestRootfulPodmanIsRefusedByDefault(t *testing.T) {
	responses := healthy()
	responses["podman info"] = Output{Stdout: "false\n"}
	f := &fake{responses: responses}

	res, err := Run(context.Background(), spec(), f, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %s, want inconclusive", res.Verdict)
	}
	if f.called("podman build") {
		t.Fatalf("built under rootful podman without permission")
	}
	if !strings.Contains(res.Headline, "--allow-rootful-podman") {
		t.Fatalf("headline should say how an administrator opts in: %s", res.Headline)
	}
}

// When podman cannot say, the answer is no.
func TestUnknownRootlessStateIsRefused(t *testing.T) {
	responses := healthy()
	responses["podman info"] = Output{ExitCode: 125, Stderr: "Error: storage not configured"}
	f := &fake{responses: responses}

	res, err := Run(context.Background(), spec(), f, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if f.called("podman build") || res.Verdict != VerdictInconclusive {
		t.Fatalf("built without confirming rootless (verdict %s)", res.Verdict)
	}
}

func TestAnAdministratorCanAllowRootful(t *testing.T) {
	responses := healthy()
	responses["podman info"] = Output{Stdout: "false\n"}
	f := &fake{responses: responses}
	s := spec()
	s.AllowRootful = true

	if _, err := Run(context.Background(), s, f, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !f.called("podman build") {
		t.Fatalf("an explicit grant should allow the build")
	}
	if f.called("podman info") {
		t.Fatalf("with the grant given, the rootless check is skipped, not run and ignored")
	}
}

func TestRootlessPodmanProceeds(t *testing.T) {
	f := &fake{responses: healthy()}
	if _, err := Run(context.Background(), spec(), f, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !f.called("podman build") {
		t.Fatalf("rootless podman should be allowed to build")
	}
}
