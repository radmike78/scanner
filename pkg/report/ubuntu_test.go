package report

import (
	"strings"
	"testing"
	"time"
)

func TestUbuntuSourceBranches(t *testing.T) {
	const id = "CVE-2024-6387"
	const raw = `{"id":"UBUNTU-CVE-2024-6387","upstream":["CVE-2024-6387"],"modified":"2025-01-01T00:00:00Z","published":"2024-07-01T00:00:00Z","affected":[{"package":{"name":"openssh","ecosystem":"Ubuntu:24.04:LTS","purl":"pkg:deb/ubuntu/openssh?arch=source&distro=noble"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]}]}`
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var r Record
	if !r.addOSV([]byte(raw), id, nil, now, true) || len(r.Sources) != 1 || r.Sources[0].Supported != 1 || r.Sources[0].ID != "OSV/UBUNTU-"+id {
		t.Fatal(r.Sources)
	}
	review := FindingReview{Package: PackageScope{Ecosystem: "deb", Distribution: "ubuntu-24.04", Stream: "stable", Platform: "linux/amd64"}, Source: "openssh", Installed: "9.6p1"}
	for suffix, want := range map[string]string{"2": "listed affected", "3": "matches Ubuntu fixed boundary", "4": "later build requires verification"} {
		review.SourceVersion = "1:9.6p1-3ubuntu13." + suffix
		if got := r.assess(&review.Package, &review); got == nil || got.State != want {
			t.Fatalf("%s: %v", suffix, got)
		}
	}
	for _, dist := range []string{"ubuntu-22.04", "ubuntu-24.04-pro", "debian-12", ""} {
		review.Package.Distribution = dist
		if r.assess(&review.Package, &review) != nil {
			t.Fatal("cross-release inference")
		}
	}
	if r.addOSV([]byte(raw), id, nil, now, true) || new(Record).addPackages(id, []byte(raw), nil, nil, now) {
		t.Fatal("duplicate or misattributed")
	}
	for _, bad := range []string{strings.Replace(raw, "noble", "jammy", 1), strings.Replace(raw, "arch=source", "arch=amd64", 1), strings.Replace(raw, "upstream", "aliases", 1), strings.Replace(raw, "UBUNTU-", "DEBIAN-", 1)} {
		if new(Record).addOSV([]byte(bad), id, nil, now, true) {
			t.Fatal("source substitution")
		}
	}
}
