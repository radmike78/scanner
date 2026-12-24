package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radmike78/scanner/pkg/admission"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/reeval"
	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/threat"
)

// registryScan scans a registry's images before anything runs them: it
// lists the repositories and tags an integration can see, scans each new
// digest once, and records it in the store that krino reeval keeps current
// and krino admit decides from.
func registryScan(args []string) error {
	fs := flag.NewFlagSet("scan --registry", flag.ContinueOnError)
	regNames := fs.String("registry", "", "registry integration(s) to scan, comma-separated (krino integrate list)")
	every := fs.Duration("every", 0, "keep running: scan again at this interval, and run krino reeval on the store between scans (for the scanner beside krino admit)")
	storeDir := fs.String("store", "", "directory recording each image's inventory and findings (required; krino admit and krino reeval read it)")
	path := fs.String("file", "", "integrations file")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	offline := fs.Bool("offline", false, "use only cached advisory data")
	rescan := fs.Bool("rescan", false, "scan digests already in the store again (normally krino reeval keeps them current without pulling)")
	maxImages := fs.Int("max-images", 0, "scan at most this many new images (0 for all)")
	platform := fs.String("platform", "linux/amd64", "platform to scan from multi-architecture images")
	format := fs.String("format", "text", "text or json")
	failOn := fs.String("fail-on", "", "deny: exit non-zero when an image would be refused under --enforce policy")
	checkProvenance := fs.Bool("provenance", true, "check signatures and attestations for each image")
	redhatUnfixed := fs.Bool("redhat-unfixed", true, "also report what Red Hat has not fixed, for Red Hat-family images")
	pol := policyFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *regNames == "" || *storeDir == "" {
		return fmt.Errorf("usage: krino scan --registry NAME[,NAME] --store DIR")
	}
	pass := func() error {
		var errs []string
		for _, n := range strings.Split(*regNames, ",") {
			if n = strings.TrimSpace(n); n == "" {
				continue
			}
			if err := scanRegistry(n, *storeDir, *path, *dbDir, *offline, *rescan, *maxImages, *platform, *format, *failOn,
				*checkProvenance, *redhatUnfixed, pol()); err != nil {
				errs = append(errs, n+": "+err.Error())
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("%s", strings.Join(errs, "; "))
		}
		return nil
	}
	if *every == 0 {
		return pass()
	}
	for {
		if err := pass(); err != nil {
			fmt.Fprintf(os.Stderr, "registry scan: %v\n", err)
		}
		// Between scans, re-match what is stored against advisory data that
		// moved: a CVE published today reaches yesterday's images without
		// pulling them again.
		reevalArgs := []string{"--store", *storeDir, "--db", *dbDir}
		if *offline {
			reevalArgs = append(reevalArgs, "--offline")
		}
		if err := reevalCmd(reevalArgs); err != nil {
			fmt.Fprintf(os.Stderr, "reeval: %v\n", err)
		}
		fmt.Fprintf(os.Stderr, "next scan in %s\n", *every)
		time.Sleep(*every)
	}
}

// scanRegistry is one pass over one registry integration.
func scanRegistry(regName, storeDirV, path, dbDirV string, offlineV, rescanV bool, maxImagesV int, platformV, formatV, failOnV string,
	provenanceV, redhatUnfixedV bool, policy admission.Policy) error {
	storeDir, dbDir, offline, rescan, maxImages, platform, format, failOn := &storeDirV, &dbDirV, &offlineV, &rescanV, &maxImagesV, &platformV, &formatV, &failOnV
	checkProvenance, redhatUnfixed := &provenanceV, &redhatUnfixedV
	ctx := context.Background()
	st := integrationStore(path)
	in, err := st.Get(regName)
	if err != nil {
		return err
	}
	all, err := st.List()
	if err != nil {
		return err
	}
	keychain, _, err := registry.Auth{Integrations: integrate.Keychain(ctx, all)}.Keychain()
	if err != nil {
		return err
	}

	d, err := integrate.Discover(ctx, in, all, keychain)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s (%s): %d repositories, %d image digest(s) from the chosen tags\n", in.Name, d.Provider, len(d.Repositories), len(d.Images))
	for _, g := range d.Gaps {
		fmt.Fprintln(os.Stderr, "gap:", g)
	}

	recorder, err := reeval.NewFileStore(*storeDir)
	if err != nil {
		return err
	}
	existing, err := recorder.List()
	if err != nil {
		return err
	}
	known := admission.NewIndex(existing)

	intel := threat.LoadWith(ctx, threat.Options{KEV: threat.KEVURL, EPSS: threat.EPSSURL, EUVD: threat.EUVDURL, Offline: *offline, Dir: *dbDir})
	fmt.Fprintln(os.Stderr, intel.Summary())
	an := &analyser{dbDir: *dbDir, offline: *offline, maxAge: 24 * time.Hour, intel: intel, cveRecords: true,
		provenance: *checkProvenance, keychain: keychain, log: os.Stderr, redhatVEX: *redhatUnfixed}

	type row struct {
		img     integrate.Image
		verdict admission.Verdict
		note    string
	}
	var rows []row
	scanned, skipped, failed := 0, 0, 0
	now := time.Now().UTC()
	for i, img := range d.Images {
		if rec := known.Lookup(img.Digest); rec != nil && !*rescan {
			skipped++
			rows = append(rows, row{img, admission.Evaluate(img.Ref(), img.Digest, rec, policy, now), "already in the store"})
			continue
		}
		if *maxImages > 0 && scanned+failed >= *maxImages {
			rows = append(rows, row{img, admission.Evaluate(img.Ref(), img.Digest, nil, policy, now), "not scanned (--max-images)"})
			continue
		}
		fmt.Fprintf(os.Stderr, "\n[%d/%d] %s (%s)\n", i+1, len(d.Images), img.Ref(), strings.Join(img.Tags, ", "))
		a, findings, err := scanImage(ctx, an, keychain, img.Ref(), *platform)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "  could not scan: %v\n", err)
			rows = append(rows, row{img, admission.Evaluate(img.Ref(), img.Digest, nil, policy, now), "scan failed: " + err.Error()})
			continue
		}
		a.Source.Reference = img.Repository + ":" + img.Tags[0]
		g := asset.Graph{Assets: []asset.Asset{*a}}
		scored := prioritize.Apply(correlate.Correlate(&g, nil).Apply(findings), &g, prioritize.DefaultPolicy())
		rec := &reeval.Record{Asset: *a, Findings: scored, Feeds: an.states(), MatchedAt: now, StoredAt: a.CollectedAt}
		if err := recorder.Put(rec); err != nil {
			return err
		}
		scanned++
		rows = append(rows, row{img, admission.Evaluate(img.Ref(), img.Digest, rec, policy, now), "scanned"})
	}

	denied := 0
	for _, r := range rows {
		if r.verdict.Decision == admission.Deny {
			denied++
		}
	}
	if *format == "json" {
		var out []map[string]any
		for _, r := range rows {
			out = append(out, map[string]any{"repository": r.img.Repository, "digest": r.img.Digest, "tags": r.img.Tags, "verdict": r.verdict, "note": r.note})
		}
		if err := writeJSON(map[string]any{"registry": in.Name, "provider": d.Provider, "gaps": d.Gaps, "images": out}); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(os.Stderr, "\n%d scanned, %d already in the store, %d failed; store %s\n\n", scanned, skipped, failed, *storeDir)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "DECISION\tACT\tSCHEDULE\tIMAGE\tTAGS\tWHY")
		for _, r := range rows {
			why := r.note
			if len(r.verdict.Reasons) > 0 {
				why = r.verdict.Reasons[0]
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\t%s\n", r.verdict.Decision, r.verdict.Act, r.verdict.Schedule,
				shortRef(r.img), strings.Join(r.img.Tags, ","), why)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		mode := "audit (warn)"
		if policy.Enforce {
			mode = "enforce"
		}
		fmt.Fprintf(os.Stderr, "\ndecisions under the %s policy krino admit would apply; keep them current with: krino reeval --store %s\n", mode, *storeDir)
	}
	if *failOn == "deny" && denied > 0 {
		return fmt.Errorf("%d image(s) would be refused", denied)
	}
	if failed > 0 {
		return fmt.Errorf("%d image(s) could not be scanned", failed)
	}
	return nil
}

func shortRef(img integrate.Image) string {
	d := strings.TrimPrefix(img.Digest, "sha256:")
	if len(d) > 12 {
		d = d[:12]
	}
	return img.Repository + "@" + d
}

// policyFlags registers the admission policy flags shared by krino admit
// and krino scan --registry, and returns a function reading them.
func policyFlags(fs *flag.FlagSet) func() admission.Policy {
	def := admission.DefaultPolicy()
	enforce := fs.Bool("enforce", false, "refuse images that fail the policy (default: admit them with a warning, to audit first)")
	blockOn := fs.String("block-on", def.BlockOn, "plan action that refuses an image: act, schedule or none")
	unscanned := fs.String("unscanned", def.Unscanned, "an image Krino has not scanned: deny, warn or allow")
	blockGaps := fs.Bool("block-gaps", false, "also refuse images whose scan could not read everything")
	maxAge := fs.Duration("max-age", def.MaxAge, "refuse results older than this (0 to disable); krino reeval refreshes them")
	unread := fs.String("unread-models", def.UnreadModels, "an AI model file that can run code and could not be read: deny, warn or allow")
	return func() admission.Policy {
		return admission.Policy{Enforce: *enforce, BlockOn: *blockOn, Unscanned: *unscanned, BlockGaps: *blockGaps, MaxAge: *maxAge, UnreadModels: *unread}
	}
}
