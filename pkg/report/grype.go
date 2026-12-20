package report

import (
	"regexp"
	"time"
)

// GrypeSnapshot is copied from the maintenance decision into BOTH the
// externally pinned worker policy and the signed independent coverage policy.
// It is never accepted from a scanner report or a CLI size argument.
type GrypeSnapshot struct {
	Scope         string `json:"scope"`
	Decision      string `json:"decision"`
	Compatibility string `json:"compatibility"`
	Schema        string `json:"schema_sha256"`
	Reader        string `json:"reader"`
	Database      string `json:"database"`
	Bytes         int64  `json:"bytes"`
	Issued        int64  `json:"issued"`
	Expires       int64  `json:"expires"`
}

const GrypeReader = "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b"
const GrypeCeiling int64 = 4 << 30

var grypeScope = regexp.MustCompile("^[a-z][a-z0-9-]{0,47}$")

// DatabaseBudget returns zero on mismatched or incomplete grants. A nonempty
// grant always requires the exact authorized length, even below the default.
func (g GrypeSnapshot) DatabaseBudget(engine, version, digest string, issued, expires time.Time) int64 {
	if g == (GrypeSnapshot{}) {
		return ImageDatabaseLimit
	}
	if engine != "grype" || version != "0.122.1" || g.Reader != GrypeReader ||
		!grypeScope.MatchString(g.Scope) || !imageHash(g.Decision) || !imageHash(g.Schema) || !imageHash(g.Compatibility) ||
		!imageHash(g.Database) || g.Database != digest || g.Bytes < 512 || g.Bytes > GrypeCeiling || g.Bytes%512 != 0 ||
		g.Issued <= 0 || g.Expires <= g.Issued || g.Expires-g.Issued > 86400 ||
		!issued.Equal(time.Unix(g.Issued, 0)) || !expires.Equal(time.Unix(g.Expires, 0)) {
		return 0
	}
	return g.Bytes
}
