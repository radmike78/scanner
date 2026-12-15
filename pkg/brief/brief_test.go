package brief

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/ssvc"
)

const netRCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

func graph(a asset.Asset, children ...asset.Asset) *asset.Graph {
	return &asset.Graph{Assets: append([]asset.Asset{a}, children...)}
}

func img(user string) asset.Asset {
	return asset.Asset{ID: "img", Kind: asset.KindContainerImage, Name: "registry/app:1", User: user,
		Config: &asset.ImageConfig{ExposedPorts: []string{"8080/tcp"}},
		Facts:  &asset.Facts{Shells: []string{"/bin/sh"}, PackageManagers: []string{"/usr/bin/apt-get"}, NetworkTools: []string{"/usr/bin/curl"}}}
}

func vuln(pkg string, cwes []string, vector string) finding.Finding {
	return finding.Finding{RuleID: "CVE-2099-0001", Asset: "img", Weaknesses: cwes,
		Package: &finding.PackageRef{PackageID: "deb:" + pkg, Name: pkg, Version: "1.0", Type: "deb"},
		Threat:  finding.Threat{CVSSVector: vector}}
}

func TestKernelPackagesInAnImageAreNotExploitableThroughIt(t *testing.T) {
	b := Build(vuln("linux-libc-dev", []string{"CWE-416"}, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), graph(img("")), Options{})
	if b.Here.Verdict != VerdictNo || b.NotAffected == nil || b.NotAffected.Justification != "vulnerable_code_not_in_execute_path" {
		t.Errorf("here = %+v, not affected = %+v", b.Here, b.NotAffected)
	}
	if !strings.Contains(b.NotAffected.Statement, "host's kernel") {
		t.Errorf("statement = %q", b.NotAffected.Statement)
	}
}

func TestInternetFacingRunningCodeExecutionIsYesAndTheStoryNamesTheAmplifiers(t *testing.T) {
	pod := asset.Asset{ID: "pod", Kind: asset.KindRunningContainer, Parents: []string{"img"},
		Workload: &asset.Workload{Namespace: "payments", Name: "api", Exposure: asset.ExposureInternet,
			Secrets: []string{"db-password"},
			Identity: &asset.Identity{ServiceAccount: "api", TokenMounted: true, Known: true,
				Risks: []string{"can read every Secret in namespace payments"}}}}
	f := vuln("libfoo", []string{"CWE-787"}, netRCE)
	f.Reachability = finding.ReachabilityExecuted
	f.Threat.KEV = true
	b := Build(f, graph(img(""), pod), Options{Mission: "high"})

	if b.Here.Verdict != VerdictYes {
		t.Errorf("verdict = %s: %+v", b.Here.Verdict, b.Here.Checks)
	}
	if b.Weakness.Class != ClassMemoryCorruption || b.Weakness.Basis != "CWE-787" {
		t.Errorf("weakness = %+v", b.Weakness)
	}
	if b.Decision.Outcome != ssvc.Act {
		t.Errorf("ssvc = %+v", b.Decision)
	}
	joined := strings.Join(b.Impact.Amplifiers, " | ")
	for _, want := range []string{"runs as root", "a shell", "apt-get", "curl", "internet", "db-password", "can read every Secret"} {
		if !strings.Contains(joined, want) {
			t.Errorf("amplifiers missing %q: %s", want, joined)
		}
	}
	if !strings.Contains(b.Impact.Story, "as root") {
		t.Errorf("story = %q", b.Impact.Story)
	}
}

func TestANetworkFlawWithNothingListeningIsUnlikely(t *testing.T) {
	pod := asset.Asset{ID: "pod", Kind: asset.KindRunningContainer, Parents: []string{"img"},
		Workload: &asset.Workload{Namespace: "batch", Name: "job", Exposure: asset.ExposureNone}}
	b := Build(vuln("libfoo", []string{"CWE-787"}, netRCE), graph(img("1000"), pod), Options{})
	if b.Here.Verdict != VerdictUnlikely {
		t.Errorf("verdict = %s", b.Here.Verdict)
	}
	// A client-side flaw (triggered by data the program fetches) is not ruled
	// out by the absence of a listening port.
	client := vuln("libfoo", []string{"CWE-787"}, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")
	if b := Build(client, graph(img("1000"), pod), Options{}); b.Here.Verdict == VerdictUnlikely || b.Here.Verdict == VerdictNo {
		t.Errorf("client-side flaw verdict = %s", b.Here.Verdict)
	}
}

func TestALocalFlawIsASecondStepNotAWayIn(t *testing.T) {
	b := Build(vuln("sudo", []string{"CWE-269"}, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), graph(img("1000")), Options{})
	if b.Here.Verdict != VerdictUnlikely || !strings.Contains(b.Here.Summary, "second step") {
		t.Errorf("here = %+v", b.Here)
	}
	if b.Weakness.Class != ClassPrivilege {
		t.Errorf("class = %s", b.Weakness.Class)
	}
}

func TestUnknownDeploymentIsPossibleAndSaysWhatIsUnknown(t *testing.T) {
	b := Build(vuln("libfoo", []string{"CWE-787"}, netRCE), graph(img("")), Options{})
	if b.Here.Verdict != VerdictPossible || !strings.Contains(b.Here.Summary, "unknown") {
		t.Errorf("here = %+v", b.Here)
	}
	var path string
	for _, c := range b.Here.Checks {
		if c.Name == "attack path" {
			path = c.Detail
		}
	}
	if !strings.Contains(path, "8080/tcp") {
		t.Errorf("attack path should name the declared port: %q", path)
	}
}

func TestStaticAbsenceIsANoWithTheRightJustification(t *testing.T) {
	f := vuln("x", nil, netRCE)
	f.Package.Type = "golang"
	f.Code = &finding.CodePresence{Verdict: finding.CodeAbsent, Detail: "none of the vulnerable functions is in /app"}
	b := Build(f, graph(img("")), Options{})
	if b.Here.Verdict != VerdictNo || b.NotAffected.Justification != "vulnerable_code_not_present" {
		t.Errorf("here = %+v vex = %+v", b.Here, b.NotAffected)
	}
}

func TestTheWorkloadLabelSetsMission(t *testing.T) {
	a := img("")
	a.Labels = map[string]string{MissionLabel: "high"}
	b := Build(vuln("libfoo", nil, netRCE), graph(a), Options{Mission: "low"})
	if b.Decision.MissionImpact.Value != "high" || b.Decision.MissionImpact.Assumed {
		t.Errorf("mission = %+v: the label outranks the default", b.Decision.MissionImpact)
	}
}

func TestDistrolessNonRootIsContainedAndSaysSo(t *testing.T) {
	a := img("65532")
	a.Facts = &asset.Facts{}
	b := Build(vuln("libfoo", []string{"CWE-94"}, netRCE), graph(a), Options{})
	if len(b.Impact.Amplifiers) != 0 || len(b.Impact.Limits) != 2 {
		t.Errorf("impact = %+v", b.Impact)
	}
	if !strings.Contains(b.Impact.Story, "user 65532") {
		t.Errorf("story = %q", b.Impact.Story)
	}
}

func TestConditionsReadV4(t *testing.T) {
	c, ok := ParseConditions("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N")
	if !ok || c.AttackVector != "network" || c.Complexity != "high" || c.Confidentiality != "high" || c.Integrity != "low" {
		t.Errorf("conditions = %+v", c)
	}
}

func TestIncompleteOrContestedKernelContext(t *testing.T) {
	f := vuln("linux-libc-dev", nil, netRCE)
	a := img("")
	a.Kind = ""
	for _, g := range []*asset.Graph{nil, graph(a), graph(asset.Asset{ID: "img", Kind: asset.KindContainerImage, Partial: true})} {
		if Build(f, g, Options{}).NotAffected != nil {
			t.Error("unproven image exclusion")
		}
	}
	for _, status := range []finding.VEXStatus{finding.VEXAffected, finding.VEXUnderInvestigation} {
		f.VEX = &finding.VEX{Status: status}
		if Build(f, graph(img("")), Options{}).NotAffected != nil {
			t.Error(status)
		}
	}
}
