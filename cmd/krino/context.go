package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/ingest"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/provenance"
)

// agreement is the scanner-agreement summary of the last import, for the plan.
var agreement []string

// importReports reconciles other scanners' reports with Krino's findings.
func importReports(b *bundle.Bundle, paths []string) error {
	a, err := soleImage(b)
	if err != nil {
		return err
	}
	var reports []*ingest.Report
	for _, p := range paths {
		r, err := ingest.Load(p, a)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		reports = append(reports, r)
	}
	merged, sum := ingest.Reconcile(b.Findings, reports, a)
	b.Findings = merged

	var counts []string
	for _, e := range sum.Engines {
		counts = append(counts, fmt.Sprintf("%s %d", e, sum.Reported[e]))
	}
	var tiers []string
	for t, n := range sum.Tiers {
		tiers = append(tiers, fmt.Sprintf("%d %s", n, t))
	}
	sort.Strings(tiers)
	agreement = []string{
		"reported: " + strings.Join(counts, ", "),
		"after reconciliation: " + strings.Join(tiers, ", "),
		fmt.Sprintf("found only by another scanner: %d (%d on packages Krino's inventory does not have, %d Debian placeholders with no CVE yet)", sum.OnlyOthers, sum.NotInventoried, sum.TempIDs),
		fmt.Sprintf("found only by Krino: %d", sum.OnlyKrino),
		fmt.Sprintf("scanners named different fixes for %d finding(s); each is explained, and the plan uses the maintainer's own advisory", sum.FixDisagreements),
	}
	agreement = append(agreement, sum.Warnings...)
	for _, l := range agreement {
		fmt.Fprintln(os.Stderr, "scanners:", l)
	}
	return nil
}

// soleImage returns the bundle's one container image: a report from another
// scanner describes one image, and matching it to the wrong one would invent
// every disagreement it then explained.
func soleImage(b *bundle.Bundle) (*asset.Asset, error) {
	var found *asset.Asset
	for i := range b.Graph.Assets {
		if b.Graph.Assets[i].Kind == asset.KindContainerImage {
			if found != nil {
				return nil, fmt.Errorf("--import needs a bundle with one container image; this one has several")
			}
			found = &b.Graph.Assets[i]
		}
	}
	if found == nil {
		return nil, fmt.Errorf("--import needs a bundle with a container image")
	}
	return found, nil
}

// attachCluster adds where each scanned image runs, from exported objects.
func attachCluster(b *bundle.Bundle, paths []string) error {
	o, err := kube.LoadFiles(paths)
	if err != nil {
		return err
	}
	var images []int
	for i := range b.Graph.Assets {
		if b.Graph.Assets[i].Kind == asset.KindContainerImage {
			images = append(images, i)
		}
	}
	total := 0
	for _, i := range images {
		img := b.Graph.Assets[i]
		before := len(b.Graph.Assets)
		n := kube.Attach(&b.Graph, &img, o)
		total += n
		for _, a := range b.Graph.Assets[before:] {
			wl := a.Workload
			fmt.Fprintf(os.Stderr, "cluster: %s runs %s (exposure %s", a.Name, img.Name, orText(string(wl.Exposure), "none"))
			if wl.Identity != nil && wl.Identity.Known {
				fmt.Fprintf(os.Stderr, ", service account %s: %d notable permission(s)", wl.Identity.ServiceAccount, len(wl.Identity.Risks))
			}
			fmt.Fprintln(os.Stderr, ")")
		}
	}
	if total == 0 {
		fmt.Fprintln(os.Stderr, "cluster: no exported pod or workload runs the scanned image (matched by digest, or by reference when no digest is reported)")
	}
	if !o.RBACProvided {
		fmt.Fprintln(os.Stderr, "cluster: no RBAC objects were exported, so what each workload's service account can do is unknown; "+
			"export roles, rolebindings, clusterroles and clusterrolebindings to include it")
	}
	return nil
}

func orText(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// provenanceCmd checks an image's signatures and attestations: the check to
// run on a base image before a fix moves to it.
func provenanceCmd(args []string) error {
	fs := flag.NewFlagSet("provenance", flag.ContinueOnError)
	signedBy := fs.String("signed-by", "", "expected keyless signer identity (regular expression)")
	issuer := fs.String("signed-by-issuer", "", "OIDC issuer of the expected signer")
	key := fs.String("signing-key", "", "public key the image should be signed with")
	platform := fs.String("platform", "linux/amd64", "platform to check in a multi-architecture image")
	ref, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if ref == "" {
		return fmt.Errorf("usage: krino provenance IMAGE [--signed-by REGEX --signed-by-issuer URL | --signing-key FILE]")
	}
	ctx := context.Background()
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return err
	}
	plat, err := v1.ParsePlatform(*platform)
	if err != nil {
		return err
	}
	img, err := remote.Image(parsed, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain), remote.WithPlatform(*plat))
	if err != nil {
		return err
	}
	d, err := img.Digest()
	if err != nil {
		return err
	}
	p, err := provenance.Check(ctx, ref, d.String(), provenance.Options{
		Registry: provenance.Remote{Ctx: ctx},
		Policy:   provenance.Policy{Identity: *signedBy, Issuer: *issuer, Key: *key},
	})
	if err != nil {
		return err
	}
	fmt.Printf("%s (%s)\n\n", ref, d)
	fmt.Printf("Signatures:   %s\n", listOr(p.Signatures, "none found"))
	fmt.Printf("Attestations: %s\n", listOr(p.Attestations, "none found"))
	fmt.Printf("SBOM:         %v\n", p.SBOM)
	fmt.Printf("Verified:     %s: %s\n", p.Verified, p.Detail)
	fmt.Printf("Checked:      %s\n", strings.Join(p.Checked, "; "))
	if p.Verified == "failed" {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

func listOr(in []string, d string) string {
	if len(in) == 0 {
		return d
	}
	return strings.Join(in, "; ")
}
