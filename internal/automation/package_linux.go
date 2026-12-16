package automation

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/radmike78/scanner/pkg/report"
)

// The approver binds a package plan to the authorized host campaign. The
// worker receives only local selectors, never the tenant, credentials or free-form advisory text.
type packagePlan struct {
	Guest      *guestPlan          `json:"guest,omitempty"`
	Scope      report.PackageScope `json:"scope"`
	Advisories map[string]string   `json:"advisories"`
	Restart    string              `json:"restart"`
	Recovery   string              `json:"recovery"`
	Profile    string              `json:"test_profile"`
	Repository string              `json:"repository"`
	Catalog    string              `json:"catalog_sha256"`
}

type localSelector struct {
	Target       string `json:"target,omitempty"`
	Disk         string `json:"disk_sha256,omitempty"`
	Advisory     string `json:"advisory,omitempty"`
	Reference    string `json:"reference,omitempty"`
	Fix          string `json:"fix_path,omitempty"`
	Profile      string `json:"profile"`
	Distribution string `json:"distribution"`
	Repository   string `json:"repository"`
	Catalog      string `json:"catalog_sha256"`
}

var advisoryID = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|DEMO-[A-Z0-9-]{1,40})$`)
var vendorRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_+-]{1,99}$`)

func (p *packagePlan) matches(a permit, c report.Campaign, m *report.Maintenance) bool {
	if p == nil || c.Package == nil || p.Scope != *c.Package || p.Scope.Platform != "linux/amd64" ||
		m == nil || !isGuest(p.Profile) && (p.Guest != nil || p.Restart != "none") || m.Restart != p.Restart || p.Recovery != m.Recovery ||
		!ident.MatchString(p.Repository) || !hash.MatchString(p.Catalog) || p.Catalog == strings.Repeat("0", 64) ||
		a.Installed == a.Candidate || len(p.Advisories) < 1 || len(p.Advisories) != len(c.Advisories) {
		return false
	}
	for _, id := range c.Advisories {
		if !advisoryID.MatchString(id) || !vendorRef.MatchString(p.Advisories[id]) {
			return false
		}
	}
	switch p.Profile {
	case guestProfile, rpmGuest:
		return p.guestMatches(c)
	case "apt-private-root/v1":
		return p.Scope.Ecosystem == "deb" && ((p.Scope.Distribution == "debian-12" && p.Scope.Stream == "bookworm") ||
			(p.Scope.Distribution == "debian-13" && p.Scope.Stream == "trixie") ||
			(p.Scope.Distribution == "ubuntu-24.04" && p.Scope.Stream == "noble"))
	case "dnf-resolution/v1":
		return p.Scope.Ecosystem == "rpm" && p.Scope.Stream == "el9-baseos" && slices.Contains([]string{"rhel-9", "rocky-9", "almalinux-9"}, p.Scope.Distribution)
	}
	return false
}

// PackageLab is separate from the legacy simulation. It only operates in
// the permit-pinned disposable image. No deploy or host mode exists.
func PackageLab(ctx context.Context, path string) (Receipt, error) {
	return dispatch(ctx, path, runner{}, true)
}
