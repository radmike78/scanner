package match

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/redhatoval"
	"github.com/radmike78/scanner/pkg/redhatvex"
)

// Red Hat's fix advisories say which builds fix a CVE. They cannot say that
// a package is affected and has no fix, will get none, or is still being
// assessed: Red Hat publishes that only as VEX. Without it a RHEL image
// looks cleaner than it is, so the VEX index is the last layer of matching
// for the Red Hat family. It only ever adds CVEs no fix advisory already
// settles for the package; it never overrides a fix.

// UseRedHatVEX attaches the VEX index. wanted records whether the caller
// asked for VEX at all, so a missing index is a gap only when it was.
func (db *DB) UseRedHatVEX(ix *redhatvex.Index, wanted bool) {
	db.vex, db.vexWanted = ix, wanted
}

// FetchRedHatVEX refreshes the VEX index in dir and reports it as feed
// state. The first run streams Red Hat's dated archive; later runs fetch
// only the documents changed since.
func FetchRedHatVEX(ctx context.Context, dir string, maxAge time.Duration, prior []feed.State, log io.Writer) feed.State {
	var before feed.State
	for _, s := range prior {
		if s.SourceID == "redhat" && s.Scope == "vex" {
			before = s
		}
	}
	st := feed.State{SourceID: "redhat", Scope: "vex", LastAttempt: time.Now().UTC()}
	res, err := redhatvex.Update(ctx, dir, redhatvex.Options{Base: vexBase, MaxAge: maxAge, Log: log})
	if err != nil {
		st.ConsecutiveFailures = before.ConsecutiveFailures + 1
		st.LastError = err.Error()
		st.LastSuccess, st.Snapshot, st.LastChange = before.LastSuccess, before.Snapshot, before.LastChange
		return st
	}
	st.LastSuccess = st.LastAttempt
	st.Snapshot = "through:" + res.Through.UTC().Format(time.RFC3339)
	st.LastChange = before.LastChange
	if st.Snapshot != before.Snapshot {
		st.LastChange = st.LastSuccess
	}
	return st
}

// Red Hat says what is unfixed a second time, in its OVAL definitions, and
// more exactly: by binary package and by module stream, where VEX names
// source packages. The two do not always agree. Where both speak about a
// CVE, the definitions decide which of a source's packages it applies to;
// and a CVE only the definitions have is reported from them.

// UseRedHatOVAL attaches the unfixed definitions for one RHEL release.
func (db *DB) UseRedHatOVAL(major string, ix *redhatoval.Index) {
	if ix == nil {
		return
	}
	if db.oval == nil {
		db.oval = map[string]*redhatoval.Index{}
	}
	db.oval[major] = ix
}

// HasRedHatOVAL reports whether the definitions for a release are attached.
func (db *DB) HasRedHatOVAL(major string) bool { return db.oval[major] != nil }

// FetchRedHatOVAL refreshes the definitions index for one RHEL release in
// dir and reports it as feed state, with the index to use: the new one,
// or the one already there when the refresh failed.
func FetchRedHatOVAL(ctx context.Context, dir, major string, maxAge time.Duration, prior []feed.State, log io.Writer) (*redhatoval.Index, feed.State) {
	scope := "oval-" + major
	var before feed.State
	for _, s := range prior {
		if s.SourceID == "redhat" && s.Scope == scope {
			before = s
		}
	}
	st := feed.State{SourceID: "redhat", Scope: scope, LastAttempt: time.Now().UTC()}
	ix, err := redhatoval.Update(ctx, dir, major, redhatoval.Options{MaxAge: maxAge, Log: log})
	if err != nil {
		st.ConsecutiveFailures = before.ConsecutiveFailures + 1
		st.LastError = err.Error()
		st.LastSuccess, st.Snapshot, st.LastChange = before.LastSuccess, before.Snapshot, before.LastChange
		return ix, st
	}
	st.LastSuccess = st.LastAttempt
	st.Snapshot = fmt.Sprintf("%d definitions, %s", ix.Len(), ix.Stamp)
	st.LastChange = before.LastChange
	if st.Snapshot != before.Snapshot {
		st.LastChange = st.LastSuccess
	}
	return ix, st
}

// RedHatMajor is the RHEL release an image of the Red Hat family is, or
// "" for any other image.
func RedHatMajor(a *asset.Asset) string {
	if !redHatFamily(a.Platform.Distro) {
		return ""
	}
	major, _, _ := strings.Cut(a.Platform.DistroVersion, ".")
	return major
}

// ovalFor is the definitions index for an image's release, when there is one.
func (db *DB) ovalFor(a *asset.Asset) *redhatoval.Index {
	if db.oval == nil {
		return nil
	}
	return db.oval[RedHatMajor(a)]
}

// vexBase is a variable so tests can serve VEX locally.
var vexBase = redhatvex.BaseURL

// redHatFamily reports whether Red Hat's VEX speaks for an image's rpms:
// RHEL and UBI, and the rebuilds, which ship the same sources.
func redHatFamily(distro string) bool {
	switch distro {
	case "rhel", "centos", "rocky", "almalinux":
		return true
	}
	return false
}

// vexProducts is the product set VEX rows are checked against.
func (db *DB) vexProducts(a *asset.Asset) map[string]bool {
	if a.Platform.Distro == "rhel" {
		return db.redHatProducts(a)
	}
	major, _, _ := strings.Cut(a.Platform.DistroVersion, ".")
	return coreRHEL(major)
}

// productCovers reports whether a VEX product (enterprise_linux:9,
// openshift:4) covers one of the image's products
// (enterprise_linux:9::baseos, openshift:4.16::el9). VEX names products
// coarsely: each of its fields must equal the image's or be a version
// prefix of it ("4" covers "4.16", not "4.1"); a field VEX leaves empty
// matches anything.
func productCovers(vex string, image map[string]bool) bool {
	vf := strings.Split(vex, ":")
	for q := range image {
		qf := strings.Split(q, ":")
		ok := len(vf) <= len(qf)
		for i := 0; ok && i < len(vf); i++ {
			switch {
			case vf[i] == "" || vf[i] == qf[i]:
			case strings.HasPrefix(qf[i], vf[i]+"."):
			default:
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// matchVEX adds the unfixed CVEs Red Hat's VEX records for a package,
// skipping CVEs a fix advisory already settled (settled).
func (db *DB) matchVEX(p asset.Package, a *asset.Asset, products map[string]bool, settled map[string]bool) []finding.Finding {
	type pick struct {
		ref   redhatvex.Ref
		score int
		// byBinary is set when the row names this binary package itself.
		byBinary bool
	}
	best := map[string]pick{}
	consider := func(refs []redhatvex.Ref, byBinary bool) {
		for _, r := range refs {
			if settled[r.CVE] {
				continue
			}
			if byBinary == r.Source {
				continue // a binary row by binary name, a source row by source name
			}
			if (r.Module == "") != (p.Module == "") || (r.Module != "" && !strings.HasPrefix(p.Module, r.Module+":")) {
				continue
			}
			if !productCovers(r.Product, products) {
				continue
			}
			// Prefer the row naming this binary, then the most specific product.
			score := len(r.Product)
			if byBinary {
				score += 1000
			}
			if prev, ok := best[r.CVE]; !ok || score > prev.score {
				best[r.CVE] = pick{r, score, byBinary}
			}
		}
	}
	if db.vex != nil {
		consider(db.vex.Lookup(p.Name), true)
	}
	if db.vex != nil && p.SourceName != "" {
		// Source rows (gawk.src), and binary rows named like the source
		// (openssl for openssl-libs), which speak for the whole build.
		consider(db.vex.Lookup(p.SourceName), false)
		if p.SourceName != p.Name {
			var named []redhatvex.Ref
			for _, r := range db.vex.Lookup(p.SourceName) {
				if !r.Source {
					r.Source = true // treated as speaking for the source build
					named = append(named, r)
				}
			}
			consider(named, false)
		}
	}
	var out []finding.Finding
	if ov := db.ovalFor(a); ov != nil {
		listed := map[string]redhatoval.Ref{}
		for _, r := range ov.Lookup(p.Name, p.Module) {
			listed[r.CVE] = r
		}
		for cve, pk := range best {
			// VEX reached this package through its source's name. The
			// definitions know the CVE and do not name this package:
			// it is another build from a source of the same name.
			if _, named := listed[cve]; !named && !pk.byBinary && ov.Has(cve) {
				delete(best, cve)
			}
		}
		for cve, r := range listed {
			if _, have := best[cve]; !have && !settled[cve] {
				out = append(out, ovalFinding(r, p, a))
			}
		}
	}
	for cve, pk := range best {
		out = append(out, vexFinding(cve, pk.ref, p, a))
	}
	return out
}

// ovalFinding is an unfixed vulnerability that Red Hat's definitions list
// for a package and its VEX does not.
func ovalFinding(r redhatoval.Ref, p asset.Package, a *asset.Asset) finding.Finding {
	state := redhatvex.Affected
	switch r.State(p.SourceName, p.Name) {
	case "Fix deferred":
		state = redhatvex.FixDeferred
	case "Will not fix":
		state = redhatvex.WillNotFix
	case "Out of support scope":
		state = redhatvex.OutOfSupport
	case "Under investigation":
		state = redhatvex.UnderInvestigation
	}
	major, _, _ := strings.Cut(a.Platform.DistroVersion, ".")
	f := vexFinding(r.CVE, redhatvex.Ref{CVE: r.CVE, Title: r.Title, Product: "enterprise_linux:" + major, Package: p.Name, Module: r.Module,
		State: state, Impact: r.Impact, CVSS: r.CVSS}, p, a)
	f.Feed = "redhat-oval"
	return f
}

func vexFinding(cve string, r redhatvex.Ref, p asset.Package, a *asset.Asset) finding.Finding {
	f := finding.Finding{
		ID:       cve,
		RuleID:   cve,
		Category: finding.CategoryVulnerability,
		Title:    r.Title,
		Asset:    a.ID,
		Package: &finding.PackageRef{
			AssetID: a.ID, PackageID: p.ID, Name: p.Name, Version: p.Version, Type: p.Type, PURL: p.PURL,
		},
		Feed: "redhat-vex",
	}
	product := "Red Hat " + r.Product
	rated := ""
	if r.Impact != "" {
		rated = "; Red Hat rates its impact " + r.Impact
	}
	switch r.State {
	case redhatvex.FixDeferred:
		f.FixState = finding.FixStateDeferred
		f.Description = "Red Hat lists this package as affected in " + product + " and has deferred the fix" + rated + "."
	case redhatvex.WillNotFix:
		f.FixState = finding.FixStateWontFix
		f.Description = "Red Hat lists this package as affected in " + product + " and will not fix it" + rated + "."
	case redhatvex.OutOfSupport:
		f.FixState = finding.FixStateWontFix
		f.Description = "Red Hat lists this package as affected in " + product + ", which is outside the support scope for this flaw: no fix will be issued" + rated + "."
	case redhatvex.UnderInvestigation:
		f.FixState = finding.FixStateUnderAnalysis
		f.Description = "Red Hat is still investigating whether this package is affected in " + product + rated + "."
	default:
		f.FixState = finding.FixStateNotFixed
		f.Description = "Red Hat lists this package as affected in " + product + " with no fix released yet" + rated + "."
	}
	if score, ok := CVSS31BaseScore(r.CVSS); ok {
		f.Severity, f.Threat.CVSSBase, f.Threat.CVSSVector = severityFor(score), score, r.CVSS
	} else {
		f.Severity = impactSeverity(r.Impact)
	}
	return f
}

// impactSeverity maps Red Hat's four-point rating.
func impactSeverity(impact string) finding.Severity {
	switch strings.ToLower(impact) {
	case "critical":
		return finding.SeverityCritical
	case "important":
		return finding.SeverityHigh
	case "moderate":
		return finding.SeverityMedium
	case "low":
		return finding.SeverityLow
	}
	return finding.SeverityUnknown
}
