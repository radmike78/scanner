package verify

import (
	"context"
	"strings"
	"testing"
	"time"
)

// fake scripts podman by matching the first two arguments, so the whole
// orchestration is testable with no container engine present.
type fake struct {
	responses map[string]Output
	calls     []string
}

func (f *fake) Run(_ context.Context, c Command) (Output, error) {
	key := c.Name
	if len(c.Args) > 0 {
		key += " " + c.Args[0]
	}
	f.calls = append(f.calls, strings.Join(append([]string{c.Name}, c.Args...), " "))
	if out, ok := f.responses[key]; ok {
		return out, nil
	}
	return Output{}, nil
}

func (f *fake) called(substr string) bool {
	for _, c := range f.calls {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func spec() Spec {
	return Spec{
		FindingID: "CVE-2024-2511",
		BaseImage: "quay.io/acme/payments@sha256:9f2c1b0e7a43d5c8b61e2f904a7d3c58e1b6f02a9c4d7e815f3a6b2c09d4e7f1",
		User:      "1001",
		Changes: []Change{{
			Kind: ChangePackage, Manager: ManagerMicroDNF,
			Package: "openssl-libs", From: "3.0.7-18.el9", To: "3.0.7-19.el9",
		}},
		StartupGrace: time.Millisecond,
		Timeout:      time.Minute,
	}
}

func healthy() map[string]Output {
	return map[string]Output{
		"podman --version": {Stdout: "podman version 5.2.2"},
		"podman info":      {Stdout: "true\n"},
		"podman build":     {Stdout: "COMMIT"},
		"podman run":       {Stdout: "3.0.7-19.el9"},
		"podman inspect":   {Stdout: "true 0"},
		"podman logs":      {Stdout: "server started"},
		"podman exec":      {Stdout: "/usr/bin/java\n/usr/lib64/libcrypto.so.3\n"},
	}
}

func TestContainerfilePinsTheVersionAndDoesNotLeaveTheImageAsRoot(t *testing.T) {
	sp := spec()
	cf := sp.Containerfile()
	if !strings.Contains(cf, "microdnf upgrade -y 'openssl-libs-3.0.7-19.el9'") {
		t.Fatalf("containerfile does not pin the fixed version:\n%s", cf)
	}
	if !strings.Contains(cf, "microdnf clean all") {
		t.Fatalf("containerfile leaves the package cache in the image:\n%s", cf)
	}
	idxRoot := strings.Index(cf, "USER root")
	idxUser := strings.Index(cf, "USER 1001")
	if idxRoot < 0 || idxUser < 0 || idxUser < idxRoot {
		t.Fatalf("the original user is not restored after the install layer:\n%s", cf)
	}
}

func TestContainerfileNeverLeavesAnUnknownUserAsRoot(t *testing.T) {
	s := spec()
	s.User = ""
	cf := s.Containerfile()
	if !strings.Contains(cf, "USER 1001") {
		t.Fatalf("with no recorded user the candidate is left as root:\n%s", cf)
	}
}

func TestABaseImageSwapNeedsTheApplicationsOwnContainerfile(t *testing.T) {
	s := spec()
	s.Changes = []Change{{Kind: ChangeBaseImage, NewBaseImage: "registry.access.redhat.com/ubi9:9.4-1123"}}
	err := s.Normalize()
	if err == nil {
		t.Fatal("accepted a base image swap with no source Containerfile: the candidate would contain the new base and none of the application")
	}
	if !strings.Contains(err.Error(), "none of the application") {
		t.Fatalf("error = %v, want it to explain why", err)
	}
}

func TestABaseImageSwapRewritesOnlyTheFirstFrom(t *testing.T) {
	s := spec()
	s.Changes = []Change{{Kind: ChangeBaseImage, NewBaseImage: "registry.access.redhat.com/ubi9:9.4-1123"}}
	s.SourceContainerfile = "FROM registry.access.redhat.com/ubi9:9.4-1071 AS build\n" +
		"RUN make\n\nFROM registry.access.redhat.com/ubi9-minimal:9.4\n" +
		"COPY --from=build /out /opt/app\nUSER 1001\nENTRYPOINT [\"/opt/app/run\"]\n"
	if err := s.Normalize(); err != nil {
		t.Fatal(err)
	}
	cf := s.Containerfile()
	if !strings.Contains(cf, "FROM registry.access.redhat.com/ubi9:9.4-1123 AS build") {
		t.Fatalf("first stage not rebased, or its stage name was lost:\n%s", cf)
	}
	if !strings.Contains(cf, "FROM registry.access.redhat.com/ubi9-minimal:9.4\n") {
		t.Fatalf("a later stage was rewritten; only the first FROM is the base under test:\n%s", cf)
	}
	for _, keep := range []string{"COPY --from=build /out /opt/app", "ENTRYPOINT"} {
		if !strings.Contains(cf, keep) {
			t.Fatalf("the application's own build steps were dropped:\n%s", cf)
		}
	}
}

func TestTheCandidateRunsWithoutPrivileges(t *testing.T) {
	f := &fake{responses: healthy()}
	if _, err := Run(context.Background(), spec(), f, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only", "--network=none", "--user=1001", "--pids-limit=512"} {
		if !f.called(flag) {
			t.Fatalf("candidate container started without %s\ncalls: %v", flag, f.calls)
		}
	}
	if f.called("--privileged") || f.called("-v /") {
		t.Fatalf("candidate was given host access: %v", f.calls)
	}
}

func TestOnlyPodmanIsEverExecuted(t *testing.T) {
	f := &fake{responses: healthy()}
	if _, err := Run(context.Background(), spec(), f, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "podman ") {
			t.Fatalf("executed something other than podman: %q", c)
		}
	}
	if _, err := (Podman{}).Run(context.Background(), Command{Name: "docker", Args: []string{"ps"}}); err == nil {
		t.Fatal("the podman runner executed docker")
	}
}

func TestAHealthyRunWithoutASmokeTestSaysWhatItProved(t *testing.T) {
	f := &fake{responses: healthy()}
	res, err := Run(context.Background(), spec(), f, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictPassWithWarnings {
		t.Fatalf("verdict = %q, want pass_with_warnings when no smoke test was given", res.Verdict)
	}
	if !strings.Contains(res.Headline, "all this proves") {
		t.Fatalf("headline = %q, want it to state the limit of the evidence", res.Headline)
	}
}

func TestASmokeTestThatPassesGivesAPlainPass(t *testing.T) {
	s := spec()
	s.SmokeTest = []string{"/usr/local/bin/selftest"}
	f := &fake{responses: healthy()}
	res, _ := Run(context.Background(), s, f, t.TempDir())
	if res.Verdict != VerdictPass {
		t.Fatalf("verdict = %q, want pass", res.Verdict)
	}
}

func TestAMissingSymbolIsReportedAsAnABIBreak(t *testing.T) {
	r := healthy()
	r["podman inspect"] = Output{Stdout: "false 127"}
	r["podman logs"] = Output{Stdout: "/app/server: symbol lookup error: undefined symbol: EVP_PKEY_get_bn_param"}
	f := &fake{responses: r}
	res, _ := Run(context.Background(), spec(), f, t.TempDir())
	if res.Verdict != VerdictIncompatible {
		t.Fatalf("verdict = %q, want incompatible", res.Verdict)
	}
	if len(res.Symptoms) == 0 || res.Symptoms[0].Code != "undefined_symbol" {
		t.Fatalf("symptoms = %+v, want the undefined symbol recognised", res.Symptoms)
	}
	if !strings.Contains(res.Symptoms[0].Suggestion, "rebuilt") {
		t.Fatalf("suggestion = %q, want the rebuild advice", res.Symptoms[0].Suggestion)
	}
}

func TestAnUnrelatedCrashIsNotBlamedOnTheFix(t *testing.T) {
	r := healthy()
	r["podman inspect"] = Output{Stdout: "false 1"}
	r["podman logs"] = Output{Stdout: "could not connect to database at db:5432: connection refused"}
	f := &fake{responses: r}
	res, _ := Run(context.Background(), spec(), f, t.TempDir())
	if res.Verdict != VerdictFailed {
		t.Fatalf("verdict = %q, want failed rather than incompatible: nothing points at the upgrade", res.Verdict)
	}
}

func TestAnUnavailableFixVersionIsAFindingNotAnInfrastructureExcuse(t *testing.T) {
	r := healthy()
	r["podman build"] = Output{ExitCode: 1, Stderr: "Error: Unable to find a match: openssl-libs-3.0.7-19.el9"}
	f := &fake{responses: r}
	res, _ := Run(context.Background(), spec(), f, t.TempDir())
	if res.Verdict != VerdictIncompatible {
		t.Fatalf("verdict = %q, want incompatible: the advisory names a version this image cannot get", res.Verdict)
	}
	if res.Symptoms[0].Code != "fix_version_unavailable" {
		t.Fatalf("symptom = %q, want fix_version_unavailable", res.Symptoms[0].Code)
	}
}

func TestABuildFailureWeCannotAttributeIsInconclusive(t *testing.T) {
	r := healthy()
	r["podman build"] = Output{ExitCode: 1, Stderr: "error pulling image: dial tcp: i/o timeout"}
	f := &fake{responses: r}
	res, _ := Run(context.Background(), spec(), f, t.TempDir())
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q, want inconclusive: a registry timeout says nothing about the fix", res.Verdict)
	}
}

func TestTheVersionIsProvenInsideTheImage(t *testing.T) {
	r := healthy()
	r["podman run"] = Output{Stdout: "3.0.7-18.el9"} // the build silently kept the old version
	f := &fake{responses: r}
	res, _ := Run(context.Background(), spec(), f, t.TempDir())
	if res.Verdict != VerdictFailed {
		t.Fatalf("verdict = %q, want failed when the package did not actually change", res.Verdict)
	}
	if res.Versions[0].Verified {
		t.Fatal("version check passed on the old version")
	}
	if f.called("--detach") {
		t.Fatal("the container was started even though the fix never made it into the image")
	}
}

func TestMissingPodmanIsInconclusiveNotAFailedFix(t *testing.T) {
	f := &fake{responses: map[string]Output{"podman --version": {ExitCode: 127, Stderr: "podman: not found"}}}
	res, _ := Run(context.Background(), spec(), f, t.TempDir())
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q, want inconclusive", res.Verdict)
	}
	if !strings.Contains(res.Headline, "podman is not available") {
		t.Fatalf("headline = %q, want it to name the real problem", res.Headline)
	}
}

func TestBehaviourIsComparedAgainstTheRecordedBaseline(t *testing.T) {
	s := spec()
	s.SmokeTest = []string{"true"}
	s.Baseline = &Baseline{
		Executables: []string{"/usr/bin/java"},
		Libraries:   []string{"/usr/lib64/libcrypto.so.3", "/opt/app/lib/log4j-core-2.17.1.jar.so"},
		ListenPorts: []int{8443},
		WindowHours: 48,
	}
	f := &fake{responses: healthy()}
	res, _ := Run(context.Background(), s, f, t.TempDir())
	if res.Verdict != VerdictPassWithWarnings {
		t.Fatalf("verdict = %q, want pass_with_warnings: the candidate did not match the baseline", res.Verdict)
	}
	if len(res.Baseline.MissingLibraries) != 1 || len(res.Baseline.MissingPorts) != 1 {
		t.Fatalf("baseline diff = %+v, want the missing library and port reported", res.Baseline)
	}
	if !strings.Contains(res.Baseline.Summary(), "not listening") {
		t.Fatalf("summary = %q, want the port difference in words", res.Baseline.Summary())
	}
}

func TestNoBaselineIsStatedRatherThanSkippedSilently(t *testing.T) {
	f := &fake{responses: healthy()}
	res, _ := Run(context.Background(), spec(), f, t.TempDir())
	if res.Baseline.Comparable {
		t.Fatal("reported a baseline comparison with no baseline")
	}
	if !strings.Contains(res.Baseline.Summary(), "would not show up here") {
		t.Fatalf("summary = %q, want the gap stated", res.Baseline.Summary())
	}
}

func TestTheContainerIsAlwaysRemoved(t *testing.T) {
	f := &fake{responses: healthy()}
	if _, err := Run(context.Background(), spec(), f, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	var name string
	var removals int
	for _, call := range f.calls {
		if rest, ok := strings.CutPrefix(call, "podman run --detach --name "); ok {
			name = strings.Fields(rest)[0]
		}
		if strings.HasPrefix(call, "podman rm ") {
			removals++
			if name == "" || call != "podman rm -f --ignore "+name {
				t.Fatalf("refusing unrelated cleanup %s", call)
			}
		}
	}
	if removals != 1 {
		t.Fatalf("expected cleanup for the test container only: %v", f.calls)
	}
}

func TestSpecValidationCatchesUnbuildablePlans(t *testing.T) {
	for _, s := range []Spec{
		{Changes: []Change{{Kind: ChangePackage, Package: "x", To: "1"}}},
		{BaseImage: "img"},
		{BaseImage: "img", Changes: []Change{{Kind: ChangePackage, Package: "x", To: "1"}}},
		{BaseImage: "img", Changes: []Change{{Kind: ChangeBaseImage}}},
	} {
		if err := s.Normalize(); err == nil {
			t.Fatalf("Normalize() = nil for %+v", s)
		}
	}
}

type brokenRunner struct {
	*fake
	fail string
}

func (r brokenRunner) Run(ctx context.Context, c Command) (Output, error) {
	out, err := r.fake.Run(ctx, c)
	if c.Args[0] == r.fail {
		return out, context.DeadlineExceeded
	}
	return out, err
}

func TestIncompleteVerification(t *testing.T) {
	for _, tc := range []struct {
		fail, state string
		status      int
	}{
		{"exec", "true 0", 0}, {"inspect", "true 0", 0}, {"run", "true 0", 0},
		{"", "true 0", 1}, {"", "true", 0}, {"", "true bad", 0}, {"", "true 0 extra", 0}, {"", "true 1", 0},
	} {
		s := spec()
		s.SmokeTest = []string{"selftest"}
		f := &fake{responses: healthy()}
		f.responses["podman inspect"] = Output{Stdout: tc.state, ExitCode: tc.status}
		res, err := Run(context.Background(), s, brokenRunner{f, tc.fail}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("%+v: got %s", tc, res.Verdict)
		}
		if tc.fail != "run" && !strings.HasPrefix(f.calls[len(f.calls)-1], "podman rm -f --ignore") {
			t.Error("missing cleanup")
		}
	}
}
