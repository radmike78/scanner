package kube

import (
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// GitOwnership is a short-lived, operator-issued attribution for a single
// repository blob. It does not authorize a patch, commit or deployment.
type GitOwnership struct {
	Tenant     string `json:"tenant"`
	Repository string `json:"repository"`
	Owner      string `json:"owner"`
	Commit     string `json:"base_commit"`
	Path       string `json:"path"`
	Source     string `json:"source"`
	Issued     int64  `json:"issued"`
	Expires    int64  `json:"expires"`
}

var (
	gitRevision = regexp.MustCompile("^[a-f0-9]{40}([a-f0-9]{24})?$")
	gitPath     = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]*/){0,11}[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	gitDevice   = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)`)
)

func (a GitOwnership) valid() bool {
	if a.Tenant != "local" || len(validation.IsDNS1123Label(a.Repository)) != 0 || len(validation.IsDNS1123Label(a.Owner)) != 0 ||
		!gitRevision.MatchString(a.Commit) || strings.Trim(a.Commit, "0") == "" || !hexPin.MatchString(a.Source) || len(a.Path) > 180 ||
		!gitPath.MatchString(a.Path) || strings.Contains(a.Path, "..") || a.Issued <= 0 || a.Expires <= a.Issued || a.Expires-a.Issued > 30*86400 {
		return false
	}
	for _, part := range strings.Split(a.Path, "/") {
		if strings.HasSuffix(part, ".") || gitDevice.MatchString(part) {
			return false
		}
	}
	return true
}

func (a GitOwnership) fingerprint() string {
	return checksum([]byte(strings.Join([]string{"krino/git-owner/v1", a.Tenant, a.Repository, a.Commit, a.Path, a.Source}, "\n")))
}

func (a GitOwnership) matches(q ReaderQuery) bool {
	now := time.Now().Unix()
	return q.Action == "ownership" && a.valid() && a.Issued <= now && a.Expires > now && q.Alias == a.Repository && q.Identity == a.fingerprint()
}
