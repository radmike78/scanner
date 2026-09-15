package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func TestAContainerOnlyEstateNeverMentionsVMs(t *testing.T) {
	g := &asset.Graph{Assets: []asset.Asset{
		{ID: "i1", Kind: asset.KindContainerImage, Platform: asset.Platform{OS: "linux"}},
		{ID: "c1", Kind: asset.KindRunningContainer, Platform: asset.Platform{OS: "linux"},
			Source: asset.Source{Runtime: asset.RuntimePodman}},
	}}
	e := Survey(g)
	if e.HasVMs() {
		t.Fatal("HasVMs() = true with no VM assets")
	}
	desc := e.Describe()
	if strings.Contains(strings.ToUpper(desc), "VM") {
		t.Fatalf("describe = %q, want no VM wording for a customer who runs containers only", desc)
	}
	if !strings.Contains(desc, "podman") {
		t.Fatalf("describe = %q, want the runtime actually in use named", desc)
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, Input{Findings: []finding.Finding{}, Estate: &e}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(buf.String()), " VM") {
		t.Fatalf("report mentions VMs:\n%s", buf.String())
	}
}

func TestVMsAppearOnlyWhenFound(t *testing.T) {
	g := &asset.Graph{Assets: []asset.Asset{
		{ID: "d1", Kind: asset.KindVMDisk, Platform: asset.Platform{OS: "windows"}},
		{ID: "v1", Kind: asset.KindRunningVM, Platform: asset.Platform{OS: "windows"}},
	}}
	e := Survey(g)
	if !e.HasVMs() {
		t.Fatal("HasVMs() = false with VM assets present")
	}
	desc := e.Describe()
	if !strings.Contains(desc, "VM disk") || !strings.Contains(desc, "running VM") {
		t.Fatalf("describe = %q, want both VM kinds named", desc)
	}
	if !strings.Contains(desc, "(Windows)") {
		t.Fatalf("describe = %q, want the platform noted for a Windows-only estate", desc)
	}
}

func TestOrchestrationIsDetectedFromPlacementNotAssumed(t *testing.T) {
	plain := Survey(&asset.Graph{Assets: []asset.Asset{
		{ID: "c1", Kind: asset.KindRunningContainer, Source: asset.Source{Runtime: asset.RuntimeDocker}},
	}})
	if plain.Orchestrated {
		t.Fatal("a plain Docker host was reported as orchestrated; its reports must not talk about namespaces")
	}
	k8s := Survey(&asset.Graph{Assets: []asset.Asset{
		{ID: "c1", Kind: asset.KindRunningContainer, Workload: &asset.Workload{Namespace: "payments"}},
	}})
	if !k8s.Orchestrated {
		t.Fatal("a workload with Kubernetes placement was not reported as orchestrated")
	}
}

func TestPluralsAndListsReadNaturally(t *testing.T) {
	one := Survey(&asset.Graph{Assets: []asset.Asset{{ID: "i1", Kind: asset.KindContainerImage}}})
	if got := one.Describe(); got != "1 container image" {
		t.Fatalf("describe = %q, want singular wording", got)
	}
	none := Survey(nil)
	if got := none.Describe(); got != "nothing scanned" {
		t.Fatalf("describe = %q, want an honest empty statement", got)
	}
}
