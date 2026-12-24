package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/threat"
)

// clusterScan scans everything running in an integrated cluster.
//
// It connects with the integration's documented method, refuses to start
// unless the identity holds every permission a scan needs, reads what is
// running, scans each distinct image once (by the digest the kubelet
// reported, which is what is actually running), and writes one bundle with
// the cluster's exposure and identities attached, ready for krino plan.
func clusterScan(args []string) error {
	fs := flag.NewFlagSet("scan --cluster", flag.ContinueOnError)
	clusterName := fs.String("cluster", "", "integration to scan (krino integrate list)")
	output := fs.String("output", "", "bundle to write (default cluster-NAME.json)")
	objectsOut := fs.String("objects", "", "also write the cluster objects read, for krino plan --k8s (default cluster-NAME.objects.json)")
	path := fs.String("file", "", "integrations file")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	offline := fs.Bool("offline", false, "use only cached advisory data")
	includePolicies := fs.Bool("include-network-policies", false, "include separately authorized read-only NetworkPolicy selectors")
	maxImages := fs.Int("max-images", 0, "scan at most this many images (0 for all)")
	skipNS := multiFlag{}
	fs.Var(&skipNS, "skip-namespace", "do not scan images that only run in this namespace (repeatable)")
	checkProvenance := fs.Bool("provenance", true, "check signatures and attestations for each image")
	redhatUnfixed := fs.Bool("redhat-unfixed", true, "also report what Red Hat has not fixed, deferred or will not fix, for Red Hat-family images")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *clusterName == "" {
		return fmt.Errorf("--cluster is required")
	}
	if *output == "" {
		*output = "cluster-" + *clusterName + ".json"
	}
	if *objectsOut == "" {
		*objectsOut = "cluster-" + *clusterName + ".objects.json"
	}
	ctx := context.Background()
	st := integrationStore(*path)
	in, err := st.Get(*clusterName)
	if err != nil {
		return err
	}
	all, err := st.List()
	if err != nil {
		return err
	}

	conn, err := integrate.Connect(ctx, in)
	if err != nil {
		return err
	}
	rep, err := integrate.CheckCluster(ctx, conn.Client)
	if err != nil {
		return err
	}
	for _, l := range rep.Summary() {
		fmt.Fprintln(os.Stderr, l)
	}
	for _, n := range conn.Notes {
		fmt.Fprintln(os.Stderr, "note:", n)
	}
	if !rep.Ready() {
		return fmt.Errorf("not scanning %s: required permissions are missing (krino integrate check %s shows which; krino integrate grant %s shows the fix)", in.Name, in.Name, in.Name)
	}

	collectInventory := integrate.Collect
	if *includePolicies {
		collectInventory = integrate.CollectWithPolicies
	}
	inv, err := collectInventory(ctx, conn.Client)
	if err != nil {
		return err
	}
	for _, g := range inv.Gaps {
		fmt.Fprintln(os.Stderr, "gap:", g)
	}
	raw, err := inv.ObjectsJSON()
	if err != nil {
		return err
	}
	if err := os.WriteFile(*objectsOut, raw, 0o600); err != nil {
		return err
	}

	images := filterImages(inv.Images, skipNS)
	if *maxImages > 0 && len(images) > *maxImages {
		fmt.Fprintf(os.Stderr, "scanning the first %d of %d images (--max-images)\n", *maxImages, len(images))
		images = images[:*maxImages]
	}
	fmt.Fprintf(os.Stderr, "%d distinct image(s) running\n\n", len(images))

	keychain, _, err := registry.Auth{Integrations: integrate.Keychain(ctx, all)}.Keychain()
	if err != nil {
		return err
	}
	intel := threat.LoadWith(ctx, threat.Options{KEV: threat.KEVURL, EPSS: threat.EPSSURL, EUVD: threat.EUVDURL, Offline: *offline, Dir: *dbDir})
	fmt.Fprintln(os.Stderr, intel.Summary())
	an := &analyser{dbDir: *dbDir, offline: *offline, maxAge: 24 * time.Hour, intel: intel, cveRecords: true,
		provenance: *checkProvenance, keychain: keychain, log: os.Stderr, redhatVEX: *redhatUnfixed}

	b := &bundle.Bundle{}
	var failed []string
	for i, img := range images {
		ref := img.PullRef()
		fmt.Fprintf(os.Stderr, "[%d/%d] %s (%d pod(s))\n", i+1, len(images), ref, len(img.Pods))
		a, findings, err := scanOne(ctx, an, keychain, ref)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  could not scan: %v\n", err)
			failed = append(failed, ref+": "+err.Error())
			continue
		}
		// Match pods by the reference they asked for, too: the kubelet's
		// digest may be of the index rather than of the platform image.
		a.Source.Reference = img.Ref
		b.Graph.Assets = append(b.Graph.Assets, *a)
		b.Findings = append(b.Findings, findings...)
	}

	// Attach where each image runs: exposure, hardening, identities.
	n := len(b.Graph.Assets)
	for i := 0; i < n; i++ {
		img := b.Graph.Assets[i]
		kube.Attach(&b.Graph, &img, inv.Objects)
	}

	corr := correlate.Correlate(&b.Graph, nil)
	b.Findings = prioritize.Apply(corr.Apply(b.Findings), &b.Graph, prioritize.DefaultPolicy())
	b.Feeds = an.states()
	for _, f := range failed {
		if len(b.Graph.Assets) > 0 {
			b.Graph.Assets[0].Gaps = append(b.Graph.Assets[0].Gaps, "image not scanned: "+f)
		}
	}
	if err := fileguard.Replace(*output, b.Write); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\nscanned %d of %d image(s), %d finding(s); bundle %s, cluster objects %s\n",
		len(images)-len(failed), len(images), len(b.Findings), *output, *objectsOut)
	fmt.Fprintf(os.Stderr, "next: krino plan --bundle %s\n", *output)
	if len(failed) > 0 {
		return fmt.Errorf("%d image(s) could not be scanned; the bundle records them as gaps", len(failed))
	}
	return nil
}

// scanOne pulls and analyses one image.
func scanOne(ctx context.Context, an *analyser, kc authn.Keychain, ref string) (*asset.Asset, []finding.Finding, error) {
	return scanImage(ctx, an, kc, ref, "")
}

// scanImage pulls and analyses one image for a platform ("" for linux/amd64).
func scanImage(ctx context.Context, an *analyser, kc authn.Keychain, ref, platform string) (*asset.Asset, []finding.Finding, error) {
	a, err := collect.Image(ctx, ref, collect.Options{Keychain: kc, Platform: platform})
	if err != nil {
		return nil, nil, err
	}
	findings, err := an.analyse(ctx, ref, a)
	if err != nil {
		return nil, nil, err
	}
	return a, findings, nil
}

func filterImages(in []integrate.RunningImage, skip []string) []integrate.RunningImage {
	if len(skip) == 0 {
		return in
	}
	var out []integrate.RunningImage
	for _, img := range in {
		keep := false
		for _, p := range img.Pods {
			ns, _, _ := strings.Cut(p, "/")
			skipped := false
			for _, s := range skip {
				if ns == s {
					skipped = true
				}
			}
			if !skipped {
				keep = true
			}
		}
		if keep {
			out = append(out, img)
		}
	}
	return out
}
