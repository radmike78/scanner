package finding

import (
	"net/url"
	"strings"
)

// StaticSource names Krino's own analysis. A prefix is not an identity.
const StaticSource = "krino static analysis: the program's function-name table, including inlined functions"

// SupportsExclusion checks consistency only. Authenticating the vendor and
// binding its statement to this build remain the importer's responsibility.
func (f Finding) SupportsExclusion() bool {
	v := f.VEX
	if v == nil || strings.TrimSpace(v.Source) == "" {
		return false
	}
	if v.Source == StaticSource || v.Source == "krino static analysis" {
		return v.Status == VEXNotAffected && v.Justification == "vulnerable_code_not_present" &&
			f.StaticAbsence() && v.Statement == f.Code.Detail && len(f.Code.Binaries) > 0
	}
	u, err := url.Parse(v.Source)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return false
	}
	if v.Status == VEXFixed {
		return true
	}
	if v.Status != VEXNotAffected {
		return false
	}
	switch v.Justification {
	case "component_not_present":
		return f.Package == nil && f.Code == nil
	case "vulnerable_code_not_present":
		return f.Code == nil || (f.Code.Verdict != CodePresent && len(f.Code.Found) == 0)
	case "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist":
		return true
	}
	return false
}

func (f Finding) StaticAbsence() bool {
	return f.Package != nil && f.Package.Type == "golang" && f.Code != nil && f.Code.Verdict == CodeAbsent && len(f.Code.Found) == 0 && strings.TrimSpace(f.Code.Detail) != ""
}

// Suppressed keeps legacy manual dispositions while rejecting a stale
// suppression if an attached VEX statement no longer supports it.
func (f Finding) Suppressed() bool {
	return f.Score != nil && f.Score.Action == ActionSuppress && (f.VEX == nil || f.SupportsExclusion())
}
