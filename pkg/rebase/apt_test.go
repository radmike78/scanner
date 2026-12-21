package rebase

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

func TestBuildOCIAPTResolution(t *testing.T) {
	a, orig, base, replacement := submitted(t, "")
	a.Schema = "krino.rebase/v2"
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	solution := linuxSolution{
		State: "resolution_only", Tenant: a.Tenant, Platform: a.Platform, Family: "debian", Release: "12",
		Issued: a.Issued.Add(-time.Minute), Expires: a.Expires.Add(time.Minute), Baseline: a.Original,
		APT: "3.0.3", Installed: sum([]byte("sample\t1.0-1\tamd64\n")),
		Review: sum([]byte("review")), Source: sum([]byte("source")), Recipe: sum([]byte("recipe")), Job: sum([]byte("job")),
		Advisories: map[string]string{"sample": "DSA-1234-1"}, Targets: map[string][2]string{"sample": {"1.0-1", "1.0-2"}},
		Architectures: map[string]string{"sample": "amd64"}, Holds: []string{"Vendor support and distribution backports require matching repository evidence."},
	}
	build := func(s linuxSolution) (*CandidateReview, error) {
		raw := encoded(t, s)
		data := encoded(t, buildProfile{Schema: "krino.rebase-profile/v1", Tenant: a.Tenant, Resolution: sum(raw)})
		a.Profile = sum(data)
		approval := encoded(t, a)
		_, review, err := BuildWithProfile(t.Context(), a.Tenant, pub, approval, ed25519.Sign(priv, approval), orig, base, replacement, OfflineProfile{Pin: a.Profile, Profile: data, Resolution: raw})
		return review, err
	}
	review, err := build(solution)
	if err != nil || review.State != "held" || review.SolverJob != solution.Job || review.Advisories["sample"] != "DSA-1234-1" || review.Resolution != sum(encoded(t, solution)) {
		t.Fatal("verified solution", err)
	}
	for _, edit := range []func(*linuxSolution){
		func(s *linuxSolution) { s.Release = "13" },
		func(s *linuxSolution) { s.DNF = "4.1" },
		func(s *linuxSolution) { s.APT = "5.0" },
		func(s *linuxSolution) { s.Advisories = map[string]string{"sample": "USN-1234-1"} },
		func(s *linuxSolution) { s.Installed = sum([]byte("extra\t1.0\tall\nsample\t1.0-1\tamd64\n")) },
		func(s *linuxSolution) { s.Architectures = map[string]string{"sample": "all"} },
		func(s *linuxSolution) { s.Targets = map[string][2]string{"sample": {"1.0-1", "1.0-3"}} },
	} {
		s := solution
		edit(&s)
		if review, err := build(s); err == nil || review != nil {
			t.Fatal("solver drift")
		}
	}
	solution.Family, solution.Release = "ubuntu", "24.04"
	solution.Advisories["sample"] = "USN-4321-1"
	solution.Installed = sum([]byte("data\t1.2\tall\nsample\t1.0-1\tamd64\n"))
	inv := asset.Asset{Platform: asset.Platform{Distro: "ubuntu", DistroVersion: "24.04"}, Packages: []asset.Package{
		{Type: "deb", Name: "sample", Version: "1.0-1", Arch: "amd64"}, {Type: "deb", Name: "data", Version: "1.2", Arch: "all"},
	}}
	if !solution.validAPT(a) || !solution.matches(&inv) {
		t.Fatal("ubuntu inventory")
	}
	inv.Packages[1].Version = "1.3"
	if solution.matches(&inv) {
		t.Fatal("unchanged dependency drift")
	}
}
