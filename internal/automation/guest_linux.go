package automation

import (
	"strings"

	"github.com/radmike78/scanner/pkg/report"
)

const guestProfile = "apt-guest/v1"
const rpmGuest = "dnf-guest/v1"

func isGuest(profile string) bool { return profile == guestProfile || profile == rpmGuest }

func (p *packagePlan) sourceOK(ref string) bool {
	s := p.Scope
	if p.Profile == guestProfile && s.Ecosystem == "deb" {
		return s.Distribution == "debian-13" && s.Stream == "trixie" && p.Repository == "trixie-security" && strings.HasPrefix(ref, "DSA-") ||
			s.Distribution == "ubuntu-24.04" && s.Stream == "noble" && p.Repository == "noble-security" && strings.HasPrefix(ref, "USN-")
	}
	if p.Profile != rpmGuest || s.Ecosystem != "rpm" || s.Stream != "el9-baseos" || p.Repository != s.Distribution+"-baseos" {
		return false
	}
	prefixes := map[string]string{"rhel-9": "RHSA-", "rocky-9": "RLSA-", "almalinux-9": "ALSA-"}
	prefix, ok := prefixes[s.Distribution]
	return ok && strings.HasPrefix(ref, prefix)
}

// Trial overlays are local only. "unchanged" disallows even recommended
// dependency upgrades. Broader transactions need a separate reviewed profile.
type guestPlan struct {
	Fleet        *FleetLink `json:"fleet,omitempty"`
	Disk         string     `json:"disk_sha256"`
	Dependencies string     `json:"dependencies"`
	Service      string     `json:"service"`
	Fix          string     `json:"fix_path"`
}

func (p *packagePlan) guestMatches(c report.Campaign) bool {
	g := p.Guest
	return g != nil && hash.MatchString(g.Disk) && g.Disk != strings.Repeat("0", 64) &&
		g.Dependencies == "unchanged" && g.Service == "systemd-journald.service" &&
		(g.Fix == "vendor_patch" || g.Fix == "vendor_backport" || g.Fix == "upgrade") &&
		p.Restart == "reboot" && p.Recovery == "restore-original" &&
		len(c.Advisories) == 1 && strings.HasPrefix(c.Advisories[0], "CVE-") && p.sourceOK(p.Advisories[c.Advisories[0]])
}
