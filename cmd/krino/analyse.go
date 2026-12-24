package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/cverecord"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/lifecycle"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/provenance"
	"github.com/radmike78/scanner/pkg/reach"
	"github.com/radmike78/scanner/pkg/redhatoval"
	"github.com/radmike78/scanner/pkg/redhatvex"
	"github.com/radmike78/scanner/pkg/threat"
)

// analyser turns one collected image into findings. It holds what is shared
// between images (advisory databases, exploitation data), so a cluster scan
// loads each once rather than once per image.
type analyser struct {
	dbDir      string
	offline    bool
	maxAge     time.Duration
	prior      []feed.State
	intel      *threat.Intel
	cveRecords bool
	provenance bool
	policy     provenance.Policy
	keychain   authn.Keychain
	log        io.Writer
	// redhatVEX adds Red Hat's unfixed, deferred and won't-fix states for
	// Red Hat-family images.
	redhatVEX  bool
	vexFetched bool
	// ovalTried holds Red Hat's definitions for each release asked for in
	// this run, nil where there were none to be had.
	ovalTried map[string]*redhatoval.Index

	dbs     map[string]*match.DB
	fetched map[match.Ecosystem]bool
	feeds   []feed.State
}

// analyse matches, enriches and checks one image. ref is what was pulled.
// It returns the findings and fills supply-chain and lifecycle data on a.
func (an *analyser) analyse(ctx context.Context, ref string, a *asset.Asset) ([]finding.Finding, error) {
	ecos := match.EcosystemsFor(a)
	// Naming the release lets the loader leave out what is written for
	// other releases, and for Debian lets it skip the archive altogether
	// when Debian's own tracker answers for this one.
	var releases map[match.Ecosystem][]string
	switch {
	case a.Platform.Distro == "ubuntu" && a.Platform.DistroVersion != "":
		releases = map[match.Ecosystem][]string{match.EcoUbuntu: {a.Platform.DistroVersion}}
	case a.Platform.Distro == "debian" && a.Platform.DistroVersion != "":
		releases = map[match.Ecosystem][]string{match.EcoDebian: {a.Platform.DistroVersion}}
	}
	db, err := an.db(ctx, ecos, releases)
	if err != nil {
		return nil, err
	}
	// Red Hat's definitions of what is unfixed, for this image's release:
	// read once a day, and once per release in a run.
	if major := match.RedHatMajor(a); major != "" && an.redhatVEX && !db.HasRedHatOVAL(major) {
		if an.ovalTried == nil {
			an.ovalTried = map[string]*redhatoval.Index{}
		}
		ix, tried := an.ovalTried[major]
		if !tried {
			if an.offline {
				if ix, err = redhatoval.Load(an.dbDir, major); err != nil {
					ix = nil
				}
			} else {
				var st feed.State
				ix, st = match.FetchRedHatOVAL(ctx, an.dbDir, major, an.maxAge, an.prior, an.log)
				an.addFeed(st)
			}
			an.ovalTried[major] = ix
		}
		db.UseRedHatOVAL(major, ix)
	}
	if db.Count == 0 && len(ecos) > 0 {
		why := "run without --offline, or point --db at a directory holding the archives"
		var errs []string
		for _, f := range an.feeds {
			for _, e := range ecos {
				if f.Scope == string(e) && f.LastError != "" {
					errs = append(errs, f.Scope+": "+f.LastError)
				}
			}
		}
		if len(errs) > 0 {
			why = "the download failed: " + strings.Join(errs, "; ")
		}
		return nil, fmt.Errorf("no advisory data for %v in %s: %s", ecos, an.dbDir, why)
	}
	fmt.Fprintf(an.log, "matched against %d advisor(ies) across %v\n", db.Count, db.Loaded)
	// Advisory data that is not there cannot find anything. Say so, so an
	// image is not read as clean for a kind of package nobody checked.
	for _, e := range db.Missing(ecos) {
		a.Partial = true
		gap := fmt.Sprintf("no %s advisory data was available, so packages of that kind were not checked for vulnerabilities", e)
		a.Gaps = append(a.Gaps, gap)
		fmt.Fprintf(an.log, "  gap: %s\n", gap)
	}

	matched := db.Match(a)
	// An advisory that was needed and could not be read is a scan that
	// may be missing findings. It stops here and is not reported as clean.
	if err := db.Err(); err != nil {
		return nil, fmt.Errorf("advisory data: %w", err)
	}
	for _, g := range db.Coverage(a) {
		a.Gaps = append(a.Gaps, g)
		fmt.Fprintf(an.log, "  gap: %s\n", g)
	}
	if an.intel != nil {
		matched = an.intel.Apply(matched)
	}

	// An image read from a file is in no registry, so there are no registry
	// signatures to look for. That is a fact about where it is, not a gap.
	_, local := collect.ArchivePath(ref)
	if an.provenance && !an.offline && !local {
		prov, err := provenance.Check(ctx, ref, a.Source.Digest, provenance.Options{
			Registry: provenance.Remote{Ctx: ctx, Keychain: an.keychain},
			Policy:   an.policy,
		})
		if err != nil {
			a.Gaps = append(a.Gaps, "provenance could not be checked: "+err.Error())
		} else {
			a.Provenance = prov
			fmt.Fprintf(an.log, "provenance: %d signature(s), %d attestation(s), SBOM %v; %s\n",
				len(prov.Signatures), len(prov.Attestations), prov.SBOM, prov.Detail)
		}
	}
	life, lifeGaps := lifecycle.Check(ctx, a, lifecycle.Options{CacheDir: an.dbDir, Offline: an.offline})
	a.Lifecycle = life
	a.Gaps = append(a.Gaps, lifeGaps...)
	for _, l := range life {
		fmt.Fprintf(an.log, "lifecycle: %s\n", l.Detail)
	}

	if an.cveRecords {
		res := cverecord.Enrich(ctx, matched, cverecord.Options{CacheDir: an.dbDir, Offline: an.offline})
		matched = cverecord.Apply(matched, res.Records)
		an.addFeed(res.State)
		fmt.Fprintf(an.log, "CVE records: %d read", len(res.Records))
		if len(res.Gaps) > 0 {
			fmt.Fprintf(an.log, ", %d could not be read (first: %s)", len(res.Gaps), res.Gaps[0])
		}
		fmt.Fprintln(an.log)
	}

	matched = reach.Check(a, matched)
	if len(a.Binaries) > 0 {
		present, absent := 0, 0
		for _, f := range matched {
			if f.Code == nil {
				continue
			}
			switch f.Code.Verdict {
			case finding.CodePresent:
				present++
			case finding.CodeAbsent:
				absent++
			}
		}
		fmt.Fprintf(an.log, "Go programs: %d read; vulnerable code present for %d finding(s), absent for %d\n", len(a.Binaries), present, absent)
	}
	return matched, nil
}

// db loads (and if needed fetches) the advisory data for a set of
// ecosystems, once per set.
func (an *analyser) db(ctx context.Context, ecos []match.Ecosystem, releases map[match.Ecosystem][]string) (*match.DB, error) {
	if an.dbs == nil {
		an.dbs = map[string]*match.DB{}
		an.fetched = map[match.Ecosystem]bool{}
	}
	names := make([]string, len(ecos))
	for i, e := range ecos {
		names[i] = string(e)
	}
	sort.Strings(names)
	key := strings.Join(names, ",")
	for _, e := range ecos {
		if r, ok := releases[e]; ok {
			key += "|" + string(e) + "=" + strings.Join(r, "+")
		}
	}
	if db, ok := an.dbs[key]; ok {
		return db, nil
	}
	var need []match.Ecosystem
	for _, e := range ecos {
		if !an.fetched[e] {
			need = append(need, e)
			an.fetched[e] = true
		}
	}
	var fetched []feed.State
	if !an.offline && len(need) > 0 {
		var err error
		fetched, err = match.Fetch(ctx, an.dbDir, need, an.maxAge, an.prior)
		if err != nil {
			return nil, err
		}
	}
	db, err := match.LoadFor(an.dbDir, ecos, releases)
	if err != nil {
		return nil, err
	}
	if slices.Contains(ecos, match.EcoRedHat) {
		if an.redhatVEX && !an.offline && !an.vexFetched {
			an.vexFetched = true
			an.addFeed(match.FetchRedHatVEX(ctx, an.dbDir, an.maxAge, an.prior, an.log))
		}
		var ix *redhatvex.Index
		if an.redhatVEX {
			if ix, err = redhatvex.Load(an.dbDir); err != nil {
				fmt.Fprintf(an.log, "Red Hat VEX index unreadable (%v); it is rebuilt on the next online scan\n", err)
				ix = nil
			}
		}
		db.UseRedHatVEX(ix, an.redhatVEX)
	}
	for _, s := range match.Reconcile(fetched, db, an.prior, time.Now().UTC()) {
		an.addFeed(s)
	}
	an.dbs[key] = db
	return db, nil
}

// addFeed records one feed state, keeping the least healthy per source and
// scope across images.
func (an *analyser) addFeed(s feed.State) {
	for i, f := range an.feeds {
		if f.SourceID == s.SourceID && f.Scope == s.Scope {
			if s.ConsecutiveFailures > f.ConsecutiveFailures {
				an.feeds[i] = s
			}
			return
		}
	}
	an.feeds = append(an.feeds, s)
}

// states is every feed state this analyser used, for the bundle.
func (an *analyser) states() []feed.State {
	out := append([]feed.State{}, an.feeds...)
	if an.intel != nil {
		out = append(out, an.intel.States(time.Now().UTC())...)
	}
	return out
}
