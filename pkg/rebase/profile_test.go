package rebase

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/asset"
)

func dockerLayout(t *testing.T, layers ...[]byte) ([]byte, string) {
	t.Helper()
	var blobs []member
	store := func(media string, content []byte) descriptor {
		ref := descriptor{media, "sha256:" + sum(content), len(content)}
		blobs = append(blobs, member{ref.name(), content})
		return ref
	}
	var diffs []string
	image := manifest{Schema: 2, Media: ocilimits.DockerManifest}
	for _, layer := range layers {
		diffs = append(diffs, "sha256:"+sum(layer))
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		if _, err := w.Write(layer); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		image.Layers = append(image.Layers, store(ocilimits.DockerLayer, b.Bytes()))
	}
	image.Config = store(ocilimits.DockerConfig, encoded(t, map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": diffs}, "config": map[string]any{}}))
	ref := store(ocilimits.DockerManifest, encoded(t, image))
	index := encoded(t, map[string]any{"schemaVersion": 2, "mediaType": ocilimits.OCI + "index.v1+json", "manifests": []descriptor{ref}})
	blobs = append(blobs, member{"index.json", index}, member{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)})
	return pack(t, blobs...), ref.Digest
}

func TestBuildOCIReviewedProfile(t *testing.T) {
	pub, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dist := member{"etc/os-release", []byte("ID=debian\nVERSION_ID=12\n")}
	first := pack(t, dist, status("1.0-1"))
	second := pack(t, dist, status("1.0-2"))
	old, id := dockerLayout(t, first)
	next, replacement := sampleImage(t, map[string]any{}, second)
	layers := [][]byte{first}
	for i := range 16 {
		layers = append(layers, pack(t, member{fmt.Sprintf("app/file%d", i), []byte("unchanged")}))
	}
	original, subject := dockerLayout(t, layers...)
	a := Approval{Schema: "krino.rebase/v1", Tenant: "demo", Platform: "linux/amd64", Original: subject, Base: id, Replacement: replacement, Issued: time.Now().UTC().Add(-time.Minute), Expires: time.Now().UTC().Add(time.Hour), Changes: []PackageChange{{"deb/sample", "1.0-1", "1.0-2"}}}
	refuse := func(input OfflineProfile) {
		t.Helper()
		raw := encoded(t, a)
		if b, review, e := BuildWithProfile(t.Context(), a.Tenant, pub, raw, ed25519.Sign(secret, raw), original, old, next, input); e == nil || b != nil || review != nil {
			t.Fatal("expected hold")
		}
	}
	refuse(OfflineProfile{})
	profile := buildProfile{Schema: "krino.rebase-profile/v1", Tenant: a.Tenant, Limits: ocilimits.Policy{Layers: 17}}
	raw := encoded(t, profile)
	media := OfflineProfile{Pin: sum(raw), Profile: raw}
	refuse(media) // A v1 decision cannot use expanded limits.
	a.Schema = "krino.rebase/v2"
	a.Profile = media.Pin
	refuse(OfflineProfile{})
	refuse(OfflineProfile{Pin: sum(old), Profile: raw})
	refuse(OfflineProfile{Pin: media.Pin, Profile: append(bytes.Clone(raw), ' ')})
	approval := encoded(t, a)
	result, review, e := BuildWithProfile(t.Context(), a.Tenant, pub, approval, ed25519.Sign(secret, approval), original, old, next, media)
	if e != nil || review.State != "held" || review.Profile != media.Pin || len(review.ApplicationLayers) != 16 {
		t.Fatal("approved build", e)
	}
	read, e := readWithLimits(t.Context(), profile.Limits, result, review.Candidate, a.Platform)
	if e != nil || read.Media != ocilimits.OCI+"manifest.v1+json" || read.Layers[1].Media != ocilimits.OCI+"layer.v1.tar+gzip" || len(read.inventory.Packages) != 1 || read.inventory.Packages[0].Version != "1.0-2" {
		t.Fatal("candidate re-inventory", e)
	}
	for _, max := range []int{-1, 0, 16, 65} {
		profile.Limits.Layers = max
		raw := encoded(t, profile)
		a.Profile = sum(raw)
		refuse(OfflineProfile{Pin: a.Profile, Profile: raw})
	}
	// Expanding a profile does not permit a Docker layer to overwrite system files.
	original, a.Original = dockerLayout(t, first, pack(t, member{"etc/private", []byte("changed")}))
	a.Profile = media.Pin
	refuse(media)
}

func TestBuildOCIResolutionBinding(t *testing.T) {
	a, _, _, _ := submitted(t, "")
	a.Schema = "krino.rebase/v2"
	a.Changes = []PackageChange{{"rpm/library", "0:1.0-1.el9", "0:1.0-2.el9"}}
	solution := linuxSolution{
		State: "resolution_only", Tenant: a.Tenant, Platform: a.Platform, Family: "ubi9", Issued: a.Issued.Add(-time.Minute), Expires: a.Expires.Add(time.Minute),
		Baseline: a.Original, DNF: "4.14.0", Review: sum([]byte("review")), Source: sum([]byte("source")), Recipe: sum([]byte("recipe")), Job: sum([]byte("job")),
		Advisories: map[string]string{"library": "RHSA-2026:1234"}, Targets: map[string][2]string{"library": {"1.0-1.el9", "1.0-2.el9"}}, Architectures: map[string]string{"library": "x86_64"},
		Holds: []string{"Vendor support and distribution backports require matching repository evidence."},
	}
	profile := func(s linuxSolution) OfflineProfile {
		resolution := encoded(t, s)
		data := encoded(t, buildProfile{Schema: "krino.rebase-profile/v1", Tenant: a.Tenant, Resolution: sum(resolution)})
		a.Profile = sum(data)
		return OfflineProfile{Pin: a.Profile, Profile: data, Resolution: resolution}
	}
	p := profile(solution)
	_, s, e := p.verify(a)
	if e != nil || s.Job != solution.Job {
		t.Fatal(e)
	}
	inv := asset.Asset{Platform: asset.Platform{Distro: "rhel", DistroVersion: "9.5"}, Packages: []asset.Package{{Name: "library", Type: "rpm", Version: a.Changes[0].From, Arch: "x86_64"}}}
	if !s.matches(&inv) {
		t.Fatal("expected exact package and release")
	}
	inv.Packages[0].Arch = "noarch"
	if s.matches(&inv) {
		t.Fatal("architecture drift")
	}
	inv.Packages[0].Arch = "x86_64"
	inv.Platform.DistroVersion = "8"
	if s.matches(&inv) {
		t.Fatal("release drift")
	}
	p.Resolution = append(p.Resolution, ' ')
	if _, _, e := p.verify(a); e == nil {
		t.Fatal("extra bytes")
	}
	for _, mutate := range []func(*linuxSolution){
		func(x *linuxSolution) { x.Holds = nil }, func(x *linuxSolution) { x.Baseline = a.Base }, func(x *linuxSolution) { x.Tenant = "other" },
		func(x *linuxSolution) { x.Expires = a.Expires.Add(-time.Second) }, func(x *linuxSolution) { x.DNF = "5.0" },
		func(x *linuxSolution) { x.Advisories = map[string]string{"library": "other"} }, func(x *linuxSolution) { x.Source = strings.Repeat("0", 64) },
		func(x *linuxSolution) { x.Targets = map[string][2]string{"library": {"1.0-1.el9", "1.0-3.el9"}} },
	} {
		changed := solution
		mutate(&changed)
		p := profile(changed)
		if _, _, e := p.verify(a); e == nil {
			t.Fatal("mismatched solver evidence")
		}
	}
}
