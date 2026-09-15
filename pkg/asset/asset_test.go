package asset

import "testing"

func graph() *Graph {
	return &Graph{Assets: []Asset{
		{
			ID:   "container_image:sha256:abc",
			Kind: KindContainerImage,
			Packages: []Package{
				{ID: "p1", Name: "openssl", Version: "3.0.7", Type: "rpm", Origin: OriginImage, Locations: []string{"/usr/lib64/libcrypto.so.3"}},
			},
		},
		{
			ID:       "running_container:pod-a",
			Kind:     KindRunningContainer,
			Parents:  []string{"container_image:sha256:abc"},
			Workload: &Workload{Exposure: ExposureCluster},
			Packages: []Package{
				{ID: "p1", Name: "openssl", Version: "3.0.7", Type: "rpm", Origin: OriginImage},
				{ID: "p2", Name: "requests", Version: "2.19.1", Type: "python", Origin: OriginDrift},
			},
		},
		{
			ID:       "running_container:pod-b",
			Kind:     KindRunningContainer,
			Parents:  []string{"container_image:sha256:abc"},
			Workload: &Workload{Exposure: ExposureInternet, Privileged: true},
		},
	}}
}

func TestEffectiveExposureTakesTheMostExposedDescendant(t *testing.T) {
	g := graph()
	if got := g.EffectiveExposure("container_image:sha256:abc"); got != ExposureInternet {
		t.Fatalf("image exposure = %q, want %q: an image is as exposed as the workloads running it", got, ExposureInternet)
	}
	if got := g.EffectiveExposure("running_container:pod-a"); got != ExposureCluster {
		t.Fatalf("pod-a exposure = %q, want %q", got, ExposureCluster)
	}
}

func TestEffectiveExposureUnknownForUnknownAsset(t *testing.T) {
	g := graph()
	if got := g.EffectiveExposure("running_vm:nope"); got != ExposureUnknown {
		t.Fatalf("exposure = %q, want unknown", got)
	}
}

func TestAncestorsTolerateCycles(t *testing.T) {
	g := &Graph{Assets: []Asset{
		{ID: "a", Parents: []string{"b"}},
		{ID: "b", Parents: []string{"a"}},
	}}
	got := g.Ancestors("a")
	if len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("ancestors = %v, want [b] without looping", ids(got))
	}
}

func TestDriftListsOnlyRuntimeAddedPackages(t *testing.T) {
	g := graph()
	a := g.ByID()["running_container:pod-a"]
	drift := a.Drift()
	if len(drift) != 1 || drift[0].Name != "requests" {
		t.Fatalf("drift = %+v, want only requests", drift)
	}
}

func TestPackagesByPathIndexesEveryLocation(t *testing.T) {
	g := graph()
	idx := g.ByID()["container_image:sha256:abc"].PackagesByPath()
	if pkgs := idx["/usr/lib64/libcrypto.so.3"]; len(pkgs) != 1 || pkgs[0].Name != "openssl" {
		t.Fatalf("index = %+v, want openssl", idx)
	}
}

func ids(as []*Asset) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.ID)
	}
	return out
}
