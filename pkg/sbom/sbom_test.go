package sbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

var made = time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)

func image() *asset.Asset {
	return &asset.Asset{
		ID: "container_image:sha256:" + strings.Repeat("ab", 32), Kind: asset.KindContainerImage,
		Name:     "registry.example.com/shop/api:1.4",
		Source:   asset.Source{Reference: "registry.example.com/shop/api:1.4", Digest: "sha256:" + strings.Repeat("ab", 32)},
		Platform: asset.Platform{OS: "linux", Architecture: "amd64", Distro: "rhel", DistroVersion: "9.4"},
		Packages: []asset.Package{
			{ID: "rpm:openssl-libs", Name: "openssl-libs", Version: "1:3.0.7-28.el9_4", Type: "rpm", Arch: "x86_64",
				PURL: "pkg:rpm/redhat/openssl-libs@3.0.7-28.el9_4?arch=x86_64&epoch=1", SourceName: "openssl", SourceVersion: "1:3.0.7-28.el9_4",
				Licenses: []string{"ASL 2.0"}, Locations: []string{"var/lib/rpm"}},
			{ID: "rpm:python3-requests", Name: "python3-requests", Version: "2.25.1-8.el9", Type: "rpm", Arch: "noarch", SourceName: "python-requests", SourceVersion: "2.25.1-8.el9"},
			// The same files as python3-requests: listed once, as the rpm.
			{ID: "python:requests", Name: "requests", Version: "2.25.1", Type: "python", PURL: "pkg:pypi/requests@2.25.1", ManagedBy: "rpm:python3-requests"},
			{ID: "npm:@sigstore/core", Name: "@sigstore/core", Version: "1.1.0", Type: "npm", PURL: "pkg:npm/@sigstore/core@1.1.0"},
		},
	}
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestCycloneDXListsWhatIsInstalled(t *testing.T) {
	b, err := Write("cyclonedx", []*asset.Asset{image()}, made, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	doc := decode(t, b)
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" || !strings.HasPrefix(doc["serialNumber"].(string), "urn:uuid:") {
		t.Fatalf("header: %v %v %v", doc["bomFormat"], doc["specVersion"], doc["serialNumber"])
	}
	subject := doc["metadata"].(map[string]any)["component"].(map[string]any)
	if subject["type"] != "container" || subject["name"] != "registry.example.com/shop/api:1.4" ||
		subject["purl"] != "pkg:oci/api@sha256%3A"+strings.Repeat("ab", 32)+"?repository_url=registry.example.com/shop/api" {
		t.Errorf("the document is about %v", subject)
	}
	purls := map[string]string{}
	types := map[string]string{}
	for _, c := range doc["components"].([]any) {
		c := c.(map[string]any)
		purl, _ := c["purl"].(string)
		purls[c["name"].(string)], types[c["name"].(string)] = purl, c["type"].(string)
	}
	want := map[string]string{
		"rhel":             "",
		"openssl-libs":     "pkg:rpm/redhat/openssl-libs@3.0.7-28.el9_4?arch=x86_64&distro=rhel-9.4&epoch=1&upstream=openssl-3.0.7-28.el9_4.src.rpm",
		"python3-requests": "pkg:rpm/rhel/python3-requests@2.25.1-8.el9?arch=noarch&distro=rhel-9.4&upstream=python-requests-2.25.1-8.el9.src.rpm",
		"@sigstore/core":   "pkg:npm/@sigstore/core@1.1.0",
	}
	for name, purl := range want {
		if got, ok := purls[name]; !ok || got != purl {
			t.Errorf("%s: package URL %q, want %q", name, got, purl)
		}
	}
	if _, listed := purls["requests"]; listed || len(purls) != len(want) {
		t.Errorf("listed %v: a library an OS package installed is listed once, as that package", purls)
	}
	if types["rhel"] != "operating-system" || types["openssl-libs"] != "library" {
		t.Errorf("types: %v", types)
	}
	// Everything listed hangs off the image.
	deps := doc["dependencies"].([]any)[0].(map[string]any)
	if len(deps["dependsOn"].([]any)) != len(want) {
		t.Errorf("dependencies: %v", deps)
	}
}

func TestSPDXListsWhatIsInstalled(t *testing.T) {
	b, err := Write("spdx", []*asset.Asset{image()}, made, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	doc := decode(t, b)
	if doc["spdxVersion"] != "SPDX-2.3" || doc["dataLicense"] != "CC0-1.0" || doc["SPDXID"] != "SPDXRef-DOCUMENT" {
		t.Fatalf("header: %v", doc)
	}
	if created := doc["creationInfo"].(map[string]any); created["created"] != "2026-12-24T17:00:00Z" || created["creators"].([]any)[0] != "Tool: krino-0.1.0" {
		t.Errorf("made by: %v", created)
	}
	pkgs := doc["packages"].([]any)
	if len(pkgs) != 4 {
		t.Fatalf("%d packages, want the image and three in it", len(pkgs))
	}
	ids := map[string]bool{}
	for _, p := range pkgs {
		p := p.(map[string]any)
		id := p["SPDXID"].(string)
		if ids[id] || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != "" {
			t.Errorf("identifier %q is repeated or not one SPDX allows", id)
		}
		ids[id] = true
		if p["name"] == "openssl-libs" {
			ref := p["externalRefs"].([]any)[0].(map[string]any)
			if ref["referenceType"] != "purl" || !strings.Contains(ref["referenceLocator"].(string), "distro=rhel-9.4") {
				t.Errorf("openssl-libs is named %v", ref)
			}
			// The package's own words for its licence are quoted, not asserted.
			if p["licenseDeclared"] != "NOASSERTION" || !strings.Contains(p["licenseComments"].(string), "ASL 2.0") {
				t.Errorf("licence: %v / %v", p["licenseDeclared"], p["licenseComments"])
			}
		}
	}
	rel := doc["relationships"].([]any)
	if len(rel) != 4 || rel[0].(map[string]any)["relationshipType"] != "DESCRIBES" || rel[1].(map[string]any)["relationshipType"] != "CONTAINS" {
		t.Errorf("relationships: %v", rel)
	}
}

// The same scan gives the same bytes, whatever order its parts arrive in.
func TestTheSameScanGivesTheSameDocument(t *testing.T) {
	for _, format := range Formats {
		a, b := image(), image()
		b.Packages[0], b.Packages[3] = b.Packages[3], b.Packages[0]
		first, err := Write(format, []*asset.Asset{a}, made, "0.1.0")
		if err != nil {
			t.Fatal(err)
		}
		second, _ := Write(format, []*asset.Asset{b}, made, "0.1.0")
		if !bytes.Equal(first, second) {
			t.Errorf("%s: the same scan gave two different documents", format)
		}
		later, _ := Write(format, []*asset.Asset{a}, made.Add(time.Hour), "0.1.0")
		if bytes.Equal(first, later) {
			t.Errorf("%s: a later scan has the same identity as an earlier one", format)
		}
	}
}

// A scan of several images is one document that keeps them apart.
func TestSeveralImagesInOneDocument(t *testing.T) {
	second := image()
	second.ID, second.Name = "container_image:sha256:"+strings.Repeat("cd", 32), "registry.example.com/shop/web:2"
	second.Source = asset.Source{Reference: second.Name, Digest: "sha256:" + strings.Repeat("cd", 32)}
	b, err := Write("cyclonedx", []*asset.Asset{second, image()}, made, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	doc := decode(t, b)
	top := doc["components"].([]any)
	if len(top) != 2 || top[0].(map[string]any)["name"] != "registry.example.com/shop/api:1.4" {
		t.Fatalf("images: %v", top)
	}
	refs := map[string]bool{}
	var walk func(c map[string]any)
	walk = func(c map[string]any) {
		ref := c["bom-ref"].(string)
		if refs[ref] {
			t.Errorf("reference %q is used twice", ref)
		}
		refs[ref] = true
		inner, _ := c["components"].([]any)
		for _, i := range inner {
			walk(i.(map[string]any))
		}
	}
	for _, c := range top {
		walk(c.(map[string]any))
	}
	if len(refs) != 10 {
		t.Errorf("%d components, want two images with four things in each", len(refs))
	}
	if s, err := Write("spdx", []*asset.Asset{second, image()}, made, "0.1.0"); err != nil || len(decode(t, s)["packages"].([]any)) != 8 {
		t.Errorf("spdx for two images: %v", err)
	}
}

func TestWhatCannotBeWritten(t *testing.T) {
	if _, err := Write("cyclonedx", nil, made, "0.1.0"); err == nil {
		t.Error("a scan with nothing in it was written")
	}
	if _, err := Write("swid", []*asset.Asset{image()}, made, "0.1.0"); err == nil || !strings.Contains(err.Error(), "cyclonedx or spdx") {
		t.Errorf("an unknown format: %v", err)
	}
}

func TestPackageURLs(t *testing.T) {
	debian := asset.Platform{Distro: "debian", DistroVersion: "12"}
	for _, c := range []struct {
		p    asset.Package
		plat asset.Platform
		want string
	}{
		{asset.Package{Name: "libc6", Version: "2.36-9+deb12u7", Type: "deb", Arch: "amd64", SourceName: "glibc", SourceVersion: "2.36-9+deb12u7", PURL: "pkg:deb/libc6@2.36-9+deb12u7"}, debian,
			"pkg:deb/debian/libc6@2.36-9%2Bdeb12u7?arch=amd64&distro=debian-12&upstream=glibc"},
		{asset.Package{Name: "libssl3", Version: "3.0.11-1~deb12u2+b1", Type: "deb", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.11-1~deb12u2"}, debian,
			"pkg:deb/debian/libssl3@3.0.11-1~deb12u2%2Bb1?arch=amd64&distro=debian-12&upstream=openssl%403.0.11-1~deb12u2"},
		{asset.Package{Name: "adduser", Version: "3.134", Type: "deb", Arch: "all", SourceName: "adduser", SourceVersion: "3.134"}, debian,
			"pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12"},
		{asset.Package{Name: "libssl3", Version: "3.5.6-r0", Type: "apk", Arch: "x86_64", SourceName: "openssl", SourceVersion: "3.5.6-r0", PURL: "pkg:apk/alpine/libssl3@3.5.6-r0"}, asset.Platform{Distro: "alpine", DistroVersion: "3.23.4"},
			"pkg:apk/alpine/libssl3@3.5.6-r0?arch=x86_64&distro=alpine-3.23.4&upstream=openssl"},
		// Nothing known about the distribution: the scan's own name stands.
		{asset.Package{Name: "zlib", Version: "1.3", Type: "apk", PURL: "pkg:apk/zlib@1.3"}, asset.Platform{}, "pkg:apk/zlib@1.3"},
		{asset.Package{Name: "requests", Version: "2.25.1", Type: "python", PURL: "pkg:pypi/requests@2.25.1"}, debian, "pkg:pypi/requests@2.25.1"},
	} {
		if got := packageURL(c.p, c.plat); got != c.want {
			t.Errorf("%s: %q, want %q", c.p.Name, got, c.want)
		}
	}
	// An image read from a file has no registry name to give.
	saved := image()
	saved.Source.Reference = "docker-archive:/tmp/api.tar"
	if got := imagePURL(saved); got != "" {
		t.Errorf("a saved image was named %q", got)
	}
}
