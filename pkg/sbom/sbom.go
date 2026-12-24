// Package sbom writes what a scan found installed as a software bill of
// materials, in the two formats other tools and procurement rules ask for:
// CycloneDX 1.6 and SPDX 2.3, both as JSON.
//
// It is a plain list of what is there: every package with its version, its
// package URL where one is known, and which image it is in. It says nothing
// about vulnerabilities; the scan's own report does that. The same scan
// always gives the same document, byte for byte.
package sbom

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

// Formats are the names a caller may ask for.
var Formats = []string{"cyclonedx", "spdx"}

// Write returns the bill of materials for these assets in the named format.
// made is when the scan was made and tool is the version of this program;
// both are written into the document.
func Write(format string, assets []*asset.Asset, made time.Time, tool string) ([]byte, error) {
	if len(assets) == 0 {
		return nil, errors.New("there is nothing in this scan to list")
	}
	list := append([]*asset.Asset(nil), assets...)
	sort.SliceStable(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	var doc any
	switch format {
	case "cyclonedx":
		doc = cycloneDX(list, made, tool)
	case "spdx":
		doc = spdx(list, made, tool)
	default:
		return nil, fmt.Errorf("unknown bill of materials format %q: use cyclonedx or spdx", format)
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// identity is a UUID made from what the document describes, so that the
// same scan names its document the same way every time.
func identity(kind string, assets []*asset.Asset, made time.Time) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n", kind, made.UTC().Format(time.RFC3339))
	for _, a := range assets {
		fmt.Fprintf(h, "%s\n%d\n", a.ID, len(a.Packages))
	}
	s := h.Sum(nil)
	s[6] = s[6]&0x0f | 0x50 // a name-based identifier
	s[8] = s[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", s[0:4], s[4:6], s[6:8], s[8:10], s[10:16])
}

// imagePURL names an image the way the package URL scheme does, when the
// image has a registry name and a digest.
func imagePURL(a *asset.Asset) string {
	ref, digest := a.Source.Reference, a.Source.Digest
	if !strings.HasPrefix(digest, "sha256:") || ref == "" || strings.Contains(ref, "docker-archive:") {
		return ""
	}
	repo := ref
	if i := strings.Index(repo, "@"); i >= 0 {
		repo = repo[:i]
	}
	if slash := strings.LastIndex(repo, "/"); strings.LastIndex(repo, ":") > slash {
		repo = repo[:strings.LastIndex(repo, ":")]
	}
	slash := strings.LastIndex(repo, "/")
	if slash < 0 || strings.ContainsAny(repo, " ?#") {
		return ""
	}
	name := strings.ToLower(repo[slash+1:])
	return "pkg:oci/" + name + "@" + strings.ReplaceAll(digest, ":", "%3A") + "?repository_url=" + strings.ToLower(repo)
}

// packageURL names a package the way the package URL scheme does. For an
// operating system package it says which distribution and release the
// package belongs to, because another tool reading this list needs that to
// find the distribution's advisories: curl 7.76.1 in RHEL 9 and in Debian
// 12 are different things. Other packages keep the name the scan gave.
func packageURL(p asset.Package, plat asset.Platform) string {
	var kind string
	switch p.Type {
	case "deb", "rpm", "apk":
		kind = p.Type
	default:
		return p.PURL
	}
	if p.Name == "" || p.Version == "" || plat.Distro == "" {
		return p.PURL
	}
	namespace := strings.ToLower(plat.Distro)
	if rest, ok := strings.CutPrefix(p.PURL, "pkg:"+kind+"/"); ok {
		// The scan may already have named the vendor (redhat for rhel).
		if ns, _, found := strings.Cut(rest, "/"); found && ns != "" && !strings.ContainsAny(ns, "@?") {
			namespace = ns
		}
	}
	version, epoch := p.Version, ""
	if kind == "rpm" {
		if e, v, ok := strings.Cut(version, ":"); ok && e != "" && strings.Trim(e, "0123456789") == "" {
			epoch, version = e, v
		}
	}
	distro := strings.ToLower(plat.Distro)
	if plat.DistroVersion != "" {
		distro += "-" + plat.DistroVersion
	}
	var q []string
	if p.Arch != "" {
		q = append(q, "arch="+escape(p.Arch))
	}
	q = append(q, "distro="+escape(distro))
	if epoch != "" && epoch != "0" {
		q = append(q, "epoch="+epoch)
	}
	// The source the package was built from: a distribution writes its
	// advisories against the source, so a reader needs it to find them.
	switch {
	case p.SourceName == "":
	case kind == "rpm" && p.SourceVersion != "":
		// rpm names a source by the file it was built from.
		v := p.SourceVersion
		if e, rest, ok := strings.Cut(v, ":"); ok && strings.Trim(e, "0123456789") == "" {
			v = rest
		}
		q = append(q, "upstream="+escape(p.SourceName+"-"+v+".src.rpm"))
	case p.SourceName != p.Name:
		upstream := p.SourceName
		if p.SourceVersion != "" && p.SourceVersion != p.Version {
			upstream += "@" + p.SourceVersion
		}
		q = append(q, "upstream="+escape(upstream))
	}
	return "pkg:" + kind + "/" + escape(namespace) + "/" + escape(strings.ToLower(p.Name)) + "@" + escape(version) + "?" + strings.Join(q, "&")
}

// escape percent-encodes everything a package URL does not allow as it is.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_', c == '~':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// sorted returns the packages to list, in a fixed order.
//
// A library that an operating system package installed is left out: it is
// the same files as that package, which is listed. Listing it again, as a
// library with its upstream version, would have every reader judge it by
// upstream's advisories, when the distribution patches it without changing
// that version.
func sorted(pkgs []asset.Package) []asset.Package {
	out := make([]asset.Package, 0, len(pkgs))
	for _, p := range pkgs {
		if p.ManagedBy == "" {
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// ---- CycloneDX 1.6 ----

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxLicense struct {
	License struct {
		Name string `json:"name"`
	} `json:"license"`
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Ref        string         `json:"bom-ref"`
	Name       string         `json:"name"`
	Version    string         `json:"version,omitempty"`
	PURL       string         `json:"purl,omitempty"`
	Licenses   []cdxLicense   `json:"licenses,omitempty"`
	Hashes     []cdxHash      `json:"hashes,omitempty"`
	Properties []cdxProperty  `json:"properties,omitempty"`
	Components []cdxComponent `json:"components,omitempty"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxDepends struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

func cycloneDX(assets []*asset.Asset, made time.Time, tool string) any {
	var top []cdxComponent
	var deps []cdxDepends
	for n, a := range assets {
		image, inside, d := cdxImage(a, fmt.Sprintf("a%d", n))
		image.Components = inside
		top = append(top, image)
		deps = append(deps, d)
	}
	subject := cdxComponent{Type: "application", Ref: "scan", Name: fmt.Sprintf("%d images scanned together", len(assets))}
	components := top
	if len(top) == 1 {
		// One image: it is what the document is about, and its packages
		// are the list.
		subject, components = top[0], top[0].Components
		subject.Components = nil
	} else {
		all := cdxDepends{Ref: "scan"}
		for _, c := range top {
			all.DependsOn = append(all.DependsOn, c.Ref)
		}
		deps = append([]cdxDepends{all}, deps...)
	}
	return map[string]any{
		"$schema":      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + identity("cyclonedx", assets, made),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": stamp(made),
			"tools": map[string]any{"components": []map[string]string{
				{"type": "application", "name": "krino", "version": tool},
			}},
			"component": subject,
		},
		"components":   components,
		"dependencies": deps,
	}
}

func cdxImage(a *asset.Asset, prefix string) (cdxComponent, []cdxComponent, cdxDepends) {
	image := cdxComponent{Type: "container", Ref: prefix, Name: a.Name, Version: a.Source.Digest, PURL: imagePURL(a)}
	if a.Kind != asset.KindContainerImage {
		image.Type = "application"
	}
	if hex, ok := strings.CutPrefix(a.Source.Digest, "sha256:"); ok && len(hex) == 64 {
		image.Hashes = []cdxHash{{Alg: "SHA-256", Content: hex}}
	}
	for _, p := range [][2]string{{"krino:image:os", a.Platform.OS}, {"krino:image:architecture", a.Platform.Architecture}} {
		if p[1] != "" {
			image.Properties = append(image.Properties, cdxProperty{p[0], p[1]})
		}
	}
	depends := cdxDepends{Ref: prefix}
	var inside []cdxComponent
	if a.Platform.Distro != "" {
		os := cdxComponent{Type: "operating-system", Ref: prefix + "-os", Name: a.Platform.Distro, Version: a.Platform.DistroVersion}
		inside = append(inside, os)
		depends.DependsOn = append(depends.DependsOn, os.Ref)
	}
	for n, p := range sorted(a.Packages) {
		c := cdxComponent{Type: "library", Ref: fmt.Sprintf("%s-p%d", prefix, n), Name: p.Name, Version: p.Version, PURL: packageURL(p, a.Platform)}
		if p.Type == asset.TypeRuntime {
			// A language runtime runs the software; it is not a part of it.
			c.Type = "platform"
		}
		for _, l := range p.Licenses {
			if l = strings.TrimSpace(l); l != "" {
				var lic cdxLicense
				lic.License.Name = l
				c.Licenses = append(c.Licenses, lic)
			}
		}
		for _, kv := range [][2]string{
			{"krino:package:type", p.Type}, {"krino:package:architecture", p.Arch},
			{"krino:package:source", p.SourceName}, {"krino:package:source_version", p.SourceVersion},
			{"krino:package:module", p.Module},
			{"krino:package:layer", p.LayerDigest},
		} {
			if kv[1] != "" {
				c.Properties = append(c.Properties, cdxProperty{kv[0], kv[1]})
			}
		}
		for _, where := range p.Locations {
			c.Properties = append(c.Properties, cdxProperty{"krino:package:found_in", where})
		}
		inside = append(inside, c)
		depends.DependsOn = append(depends.DependsOn, c.Ref)
	}
	return image, inside, depends
}

// ---- SPDX 2.3 ----

type spdxRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type spdxPackage struct {
	ID          string         `json:"SPDXID"`
	Name        string         `json:"name"`
	Version     string         `json:"versionInfo,omitempty"`
	Download    string         `json:"downloadLocation"`
	Analyzed    bool           `json:"filesAnalyzed"`
	Concluded   string         `json:"licenseConcluded"`
	Declared    string         `json:"licenseDeclared"`
	LicenseNote string         `json:"licenseComments,omitempty"`
	Copyright   string         `json:"copyrightText"`
	Purpose     string         `json:"primaryPackagePurpose,omitempty"`
	Source      string         `json:"sourceInfo,omitempty"`
	Checksums   []spdxChecksum `json:"checksums,omitempty"`
	Refs        []spdxRef      `json:"externalRefs,omitempty"`
}

type spdxRelation struct {
	From string `json:"spdxElementId"`
	Kind string `json:"relationshipType"`
	To   string `json:"relatedSpdxElement"`
}

func spdx(assets []*asset.Asset, made time.Time, tool string) any {
	const unknown = "NOASSERTION"
	var packages []spdxPackage
	var relations []spdxRelation
	name := fmt.Sprintf("%d images scanned together", len(assets))
	if len(assets) == 1 {
		name = assets[0].Name
	}
	for n, a := range assets {
		image := spdxPackage{
			ID: fmt.Sprintf("SPDXRef-image-%d", n), Name: a.Name, Version: a.Source.Digest,
			Download: unknown, Concluded: unknown, Declared: unknown, Copyright: unknown, Purpose: "CONTAINER",
		}
		if a.Kind != asset.KindContainerImage {
			image.Purpose = "APPLICATION"
		}
		if hex, ok := strings.CutPrefix(a.Source.Digest, "sha256:"); ok && len(hex) == 64 {
			image.Checksums = []spdxChecksum{{"SHA256", hex}}
		}
		if purl := imagePURL(a); purl != "" {
			image.Refs = []spdxRef{{"PACKAGE-MANAGER", "purl", purl}}
		}
		if a.Platform.Distro != "" {
			image.Source = strings.TrimSpace("built on " + a.Platform.Distro + " " + a.Platform.DistroVersion)
		}
		packages = append(packages, image)
		relations = append(relations, spdxRelation{"SPDXRef-DOCUMENT", "DESCRIBES", image.ID})
		for i, p := range sorted(a.Packages) {
			pkg := spdxPackage{
				ID: fmt.Sprintf("SPDXRef-image-%d-package-%d", n, i), Name: p.Name, Version: p.Version,
				Download: unknown, Concluded: unknown, Declared: unknown, Copyright: unknown,
			}
			if len(p.Licenses) > 0 {
				// A package's own words for its licence are not always a
				// licence expression SPDX accepts, so they are quoted and
				// not asserted.
				pkg.LicenseNote = "The package declares: " + strings.Join(p.Licenses, "; ")
			}
			if purl := packageURL(p, a.Platform); purl != "" {
				pkg.Refs = []spdxRef{{"PACKAGE-MANAGER", "purl", purl}}
			}
			var from []string
			if p.Type != "" {
				from = append(from, p.Type+" package")
			}
			if p.SourceName != "" && p.SourceName != p.Name {
				from = append(from, "built from "+strings.TrimSpace(p.SourceName+" "+p.SourceVersion))
			}
			if len(p.Locations) > 0 {
				from = append(from, "found in "+strings.Join(p.Locations, ", "))
			}
			pkg.Source = strings.Join(from, "; ")
			packages = append(packages, pkg)
			relations = append(relations, spdxRelation{image.ID, "CONTAINS", pkg.ID})
		}
	}
	id := identity("spdx", assets, made)
	return map[string]any{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            "SPDXRef-DOCUMENT",
		"name":              name,
		"documentNamespace": "https://spdx.org/spdxdocs/krino-" + id,
		"creationInfo": map[string]any{
			"created":  stamp(made),
			"creators": []string{"Tool: krino-" + tool},
		},
		"packages":      packages,
		"relationships": relations,
	}
}
