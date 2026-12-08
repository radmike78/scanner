package kube

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
)

func scanned() (*asset.Graph, *asset.Asset) {
	g := &asset.Graph{Assets: []asset.Asset{{ID: "img", Kind: asset.KindContainerImage,
		Source: asset.Source{Reference: "registry.example/payments:1.4", Digest: "sha256:aaa"}}}}
	return g, &g.Assets[0]
}

func TestPodsRunningTheImageGetExposureHardeningAndIdentity(t *testing.T) {
	o, err := LoadFiles([]string{"testdata/cluster.json"})
	if err != nil {
		t.Fatal(err)
	}
	g, img := scanned()
	if n := Attach(g, img, o); n != 2 {
		t.Fatalf("attached %d, want 2 (api and worker; not the pod running another image)", n)
	}
	by := map[string]*asset.Workload{}
	for _, a := range g.Assets[1:] {
		by[a.Workload.Name] = a.Workload
		if a.Parents[0] != "img" {
			t.Errorf("%s is not linked to the image", a.Name)
		}
	}
	api, worker := by["api-7d9f"], by["worker-1"]

	if api.Exposure != asset.ExposureInternet {
		t.Errorf("api exposure = %s: an Ingress routes to its Service", api.Exposure)
	}
	if worker.Exposure != asset.ExposureCluster {
		t.Errorf("worker exposure = %s", worker.Exposure)
	}
	if strings.Join(api.Secrets, ",") != "api-tls,db-credentials" {
		t.Errorf("secrets = %v", api.Secrets)
	}
	if strings.Join(api.HostPath, ",") != "/var/log" || strings.Join(api.AddedCapabilities, ",") != "NET_ADMIN" {
		t.Errorf("hostPath %v caps %v", api.HostPath, api.AddedCapabilities)
	}
	if !api.RunAsRoot {
		t.Error("api sets no user and the image sets none: it runs as root")
	}
	if worker.RunAsRoot || worker.RunAsUser != "10001" {
		t.Errorf("worker root=%v user=%q", worker.RunAsRoot, worker.RunAsUser)
	}

	risks := strings.Join(api.Identity.Risks, " | ")
	for _, want := range []string{"can read every Secret in namespace payments", "can start or change workloads in namespace payments"} {
		if !strings.Contains(risks, want) {
			t.Errorf("api risks missing %q: %s", want, risks)
		}
	}
	if !api.Identity.TokenMounted || !api.Identity.Known {
		t.Errorf("api identity = %+v", api.Identity)
	}
	// The worker is bound to cluster-admin, but its token is not mounted:
	// the permission exists, the container cannot present it.
	if worker.Identity.TokenMounted {
		t.Error("worker token is not mounted")
	}
	if !strings.Contains(strings.Join(worker.Identity.Risks, " "), "full control of the cluster") {
		t.Errorf("worker risks = %v", worker.Identity.Risks)
	}
}

func TestLabelsAndAnnotationsCarryMissionAndOwner(t *testing.T) {
	o, _ := LoadFiles([]string{"testdata/cluster.json"})
	g, img := scanned()
	Attach(g, img, o)
	for _, a := range g.Assets[1:] {
		if a.Workload.Name == "api-7d9f" && (a.Labels["krino.dev/mission"] != "high" || a.Labels["krino.dev/owner"] != "team-payments") {
			t.Errorf("labels = %v", a.Labels)
		}
	}
}

func TestWithoutRBACTheIdentityIsUnknownNotEmpty(t *testing.T) {
	o, _ := LoadFiles([]string{"testdata/cluster.json"})
	o.Bindings, o.Roles, o.RBACProvided = nil, map[string][]Rule{}, false
	g, img := scanned()
	Attach(g, img, o)
	for _, a := range g.Assets[1:] {
		if a.Workload.Identity.Known {
			t.Errorf("%s: identity claims to be known with no RBAC data", a.Name)
		}
	}
}

func TestYAMLAndControllersWithoutPods(t *testing.T) {
	o := &Objects{Accounts: map[string]ServiceAccount{}, Roles: map[string][]Rule{}}
	err := o.add([]byte(`apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: "registry.example/payments:1.4", securityContext: {privileged: true}}]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: shop}
spec: {type: LoadBalancer, selector: {app: web}}
`))
	if err != nil {
		t.Fatal(err)
	}
	g, img := scanned()
	if n := Attach(g, img, o); n != 1 {
		t.Fatalf("attached %d", n)
	}
	wl := g.Assets[1].Workload
	if wl.Kind != "Deployment" || wl.Exposure != asset.ExposureInternet || !wl.Privileged {
		t.Errorf("workload = %+v", wl)
	}
}

func TestAPodReportingTheIndexDigestRunsTheImage(t *testing.T) {
	img := &asset.Asset{ID: "img", Source: asset.Source{Reference: "r/x:1", Digest: "sha256:platform", IndexDigest: "sha256:index"}}
	if !runs(img, "r/x:1", "sha256:index") || !runs(img, "r/x:1", "sha256:platform") || runs(img, "r/x:1", "sha256:other") {
		t.Error("digest matching is wrong")
	}
}
