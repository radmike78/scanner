package rebase

import (
	"regexp"
	"slices"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
)

var (
	aptVersion   = regexp.MustCompile(`^[23]\.[0-9]{1,4}(\.[0-9]{1,4}){0,2}$`)
	debName      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	debVersion   = regexp.MustCompile(`^(?:[0-9]{1,8}:)?[0-9][a-zA-Z0-9.+~]*(?:-[a-zA-Z0-9.+~]+)*$`)
	debNotice    = regexp.MustCompile(`^DSA-[0-9]{4,7}-[0-9]{1,3}$`)
	ubuntuNotice = regexp.MustCompile(`^USN-[0-9]{4,7}-[0-9]{1,3}$`)
)

func (s *linuxSolution) validAPT(a Approval) bool {
	if s.DNF != "" || !aptVersion.MatchString(s.APT) || !realHash(s.Installed) {
		return false
	}
	var advisory *regexp.Regexp
	switch {
	case s.Family == "debian" && (s.Release == "12" || s.Release == "13"):
		advisory = debNotice
	case s.Family == "ubuntu" && (s.Release == "22.04" || s.Release == "24.04"):
		advisory = ubuntuNotice
	default:
		return false
	}
	for _, c := range a.Changes {
		name, ok := strings.CutPrefix(c.Name, "deb/")
		arch := s.Architectures[name]
		if !ok || !debName.MatchString(name) || !advisory.MatchString(s.Advisories[name]) ||
			arch != "amd64" && arch != "all" || s.Targets[name] != [2]string{c.From, c.To} ||
			!debVersion.MatchString(c.From) || !debVersion.MatchString(c.To) {
			return false
		}
	}
	return true
}

// Reproduce the resolver's sorted dpkg-query projection for the exact base
// and application. Include unchanged dependencies in the comparison.
func (s *linuxSolution) matchesAPT(a *asset.Asset) bool {
	if a.Platform.Distro != s.Family || a.Platform.DistroVersion != s.Release {
		return false
	}
	pkgs := uniquePackages(a)
	for name, arch := range s.Architectures {
		if pkgs["deb/"+name].Arch != arch {
			return false
		}
	}
	names := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		if p.Type != "deb" {
			continue
		}
		if !debName.MatchString(p.Name) || len(p.Version) > 128 || !debVersion.MatchString(p.Version) ||
			p.Arch != "amd64" && p.Arch != "all" {
			return false
		}
		names = append(names, p.Name)
	}
	if len(names) == 0 || len(names) > 2048 {
		return false
	}
	slices.Sort(names)
	var rows strings.Builder
	for _, name := range names {
		p := pkgs["deb/"+name]
		rows.WriteString(name + "\t" + p.Version + "\t" + p.Arch + "\n")
	}
	return sum([]byte(rows.String())) == s.Installed
}
