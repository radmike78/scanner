package rebase

import (
	"encoding/json/v2"
	"regexp"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/asset"
)

// OfflineProfile contains two independent bindings. The operator supplies Pin
// out of band and the construction authority signs the same profile digest.
// Neither a file from the reviewed image nor a tenant request can raise limits.
type OfflineProfile struct {
	Pin        string
	Profile    []byte
	Resolution []byte
}

type buildProfile struct {
	Schema     string           `json:"schema"`
	Tenant     string           `json:"tenant"`
	Limits     ocilimits.Policy `json:"limits"`
	Resolution string           `json:"resolution_sha256,omitempty"`
}

type linuxSolution struct {
	State         string               `json:"state"`
	Tenant        string               `json:"tenant"`
	Platform      string               `json:"platform"`
	Family        string               `json:"family"`
	Issued        time.Time            `json:"issued"`
	Expires       time.Time            `json:"expires"`
	DNF           string               `json:"dnf,omitempty"`
	APT           string               `json:"apt,omitempty"`
	Release       string               `json:"release,omitempty"`
	Installed     string               `json:"installed_sha256,omitempty"`
	Baseline      string               `json:"baseline"`
	Review        string               `json:"review_sha256"`
	Source        string               `json:"source_sha256"`
	Recipe        string               `json:"candidate_recipe_sha256"`
	Targets       map[string][2]string `json:"targets"`
	Advisories    map[string]string    `json:"advisories"`
	Architectures map[string]string    `json:"architectures"`
	Holds         []string             `json:"holds"`
	Job           string               `json:"job_sha256"`
}

var (
	el9Version    = regexp.MustCompile(`^(?:[0-9]{1,8}:)?[A-Za-z0-9._+~^]+-[0-9][A-Za-z0-9._+~^]*\.el9(?:[_.][A-Za-z0-9._+~^]+)?$`)
	profileHash   = regexp.MustCompile("^[a-f0-9]{64}$")
	advisoryID    = regexp.MustCompile("^RHSA-[0-9]{4}:[0-9]{4,8}$")
	solverVersion = regexp.MustCompile(`^4\.[0-9]{1,4}(\.[0-9]{1,4}){0,2}$`)
	el9Release    = regexp.MustCompile(`^9(\.[0-9]{1,3})?$`)
)

func realHash(s string) bool { return profileHash.MatchString(s) && s != strings.Repeat("0", 64) }

func (profile OfflineProfile) config(a Approval) (buildProfile, error) {
	var p buildProfile
	if a.Schema == "krino.rebase/v1" {
		if profile.Pin != "" || len(profile.Profile) != 0 || len(profile.Resolution) != 0 || a.Profile != "" {
			return p, errDenied
		}
		return p, nil
	}
	if a.Schema != "krino.rebase/v2" || !realHash(profile.Pin) || a.Profile != profile.Pin || len(profile.Profile) > 4096 ||
		sum(profile.Profile) != profile.Pin || json.Unmarshal(profile.Profile, &p, json.RejectUnknownMembers(true)) != nil ||
		p.Schema != "krino.rebase-profile/v1" || p.Tenant != a.Tenant || !p.Limits.Valid() ||
		p.Resolution != "" && !realHash(p.Resolution) {
		return buildProfile{}, errDenied
	}
	return p, nil
}

// NeedsResolution lets the Linux worker select the single fixed evidence
// filename only after authenticating the profile and construction approval.
func (profile OfflineProfile) NeedsResolution(a Approval) (bool, error) {
	p, err := profile.config(a)
	return p.Resolution != "", err
}

func (profile OfflineProfile) verify(a Approval) (buildProfile, *linuxSolution, error) {
	p, err := profile.config(a)
	if err != nil {
		return buildProfile{}, nil, errDenied
	}
	if p.Resolution == "" {
		if len(profile.Resolution) != 0 {
			return buildProfile{}, nil, errDenied
		}
		return p, nil, nil
	}
	var s linuxSolution
	if len(profile.Resolution) > 64<<10 || sum(profile.Resolution) != p.Resolution || json.Unmarshal(profile.Resolution, &s, json.RejectUnknownMembers(true)) != nil ||
		s.State != "resolution_only" || s.Tenant != a.Tenant || s.Baseline != a.Original || s.Platform != "linux/amd64" || s.Platform != a.Platform ||
		!realHash(s.Job) || !realHash(s.Review) || !realHash(s.Source) || !realHash(s.Recipe) || s.Source == s.Recipe ||
		s.Issued.IsZero() || s.Issued.After(a.Issued) || s.Expires.Before(a.Expires) || s.Expires.Sub(s.Issued) > 24*time.Hour ||
		len(s.Holds) != 1 || s.Holds[0] != "Vendor support and distribution backports require matching repository evidence." ||
		len(s.Targets) != len(a.Changes) || len(s.Targets) > 32 || len(s.Architectures) != len(s.Targets) || len(s.Advisories) != len(s.Targets) {
		return buildProfile{}, nil, errDenied
	}
	if s.Family == "debian" || s.Family == "ubuntu" {
		if !s.validAPT(a) {
			return buildProfile{}, nil, errDenied
		}
		return p, &s, nil
	}
	if (s.Family != "ubi9" && s.Family != "rhel9") || !solverVersion.MatchString(s.DNF) || s.APT != "" || s.Installed != "" || s.Release != "" {
		return buildProfile{}, nil, errDenied
	}
	for _, c := range a.Changes {
		name, ok := strings.CutPrefix(c.Name, "rpm/")
		target := s.Targets[name]
		arch := s.Architectures[name]
		if !ok || name == "" || !advisoryID.MatchString(s.Advisories[name]) || arch != "x86_64" && arch != "noarch" ||
			!el9Version.MatchString(target[0]) || !el9Version.MatchString(target[1]) ||
			strings.TrimPrefix(target[0], "0:") != strings.TrimPrefix(c.From, "0:") || strings.TrimPrefix(target[1], "0:") != strings.TrimPrefix(c.To, "0:") {
			return buildProfile{}, nil, errDenied
		}
	}
	return p, &s, nil
}

func (s *linuxSolution) matches(a *asset.Asset) bool {
	if s == nil {
		return true
	}
	if s.APT != "" {
		return s.matchesAPT(a)
	}
	if a.Platform.Distro != "rhel" || !el9Release.MatchString(a.Platform.DistroVersion) {
		return false
	}
	pkgs := uniquePackages(a)
	for name, arch := range s.Architectures {
		if pkgs["rpm/"+name].Arch != arch {
			return false
		}
	}
	return true
}

// ArchiveLimit rechecks any solver evidence before allocating image buffers.
func (profile OfflineProfile) ArchiveLimit(a Approval) (int64, error) {
	settings, _, err := profile.verify(a)
	if err != nil {
		return 0, err
	}
	return settings.Limits.Archive(), nil
}

// InventoryPair returns the private v2 inventory exports. Preserve these
// separately. They are worker observations and not independent evidence.
func (r *CandidateReview) InventoryPair() ([]byte, []byte) {
	return r.originalInventory, r.candidateInventory
}

// Project the same inventory as inventory-oci. Exclude runtime configuration,
// command lines, labels and binary metadata. Preserve the actual capture time.
func projectInventory(a *asset.Asset) ([]byte, error) {
	if a == nil || a.Partial || len(a.Gaps) > 0 || len(a.Packages) == 0 {
		return nil, errDrift
	}
	inventory := *a
	inventory.Config = nil
	inventory.User = ""
	inventory.Binaries = nil
	encoded, err := json.Marshal(inventory, json.Deterministic(true))
	if err != nil || len(encoded) > 16<<20 {
		return nil, errImage
	}
	return encoded, nil
}
