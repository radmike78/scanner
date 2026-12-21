package collect

import (
	"strings"
	"testing"
)

const dpkgSample = `Package: coreutils
Architecture: amd64
Status: install ok installed
Priority: required
Version: 9.1-1
Description: GNU core utilities

Package: openssl
Status: install ok installed
Source: openssl (3.0.20-1~deb12u2)
Version: 3.0.20-1~deb12u2

Package: libgcc-s1
Status: install ok installed
Source: gcc-12
Version: 12.2.0-14+deb12u1

Package: removed-thing
Status: deinstall ok config-files
Version: 1.0-1

Package: half-installed
Status: install ok half-configured
Version: 2.0-1
`

func TestDpkgReportsOnlyInstalledPackages(t *testing.T) {
	pkgs, err := dpkgStatus(strings.NewReader(dpkgSample))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, p := range pkgs {
		names[p.Name] = p.Version
	}
	if len(pkgs) != 3 {
		t.Fatalf("packages = %d (%v), want 3: a purged package leaves its stanza behind and must not be reported", len(pkgs), names)
	}
	if pkgs[0].Arch != "amd64" || pkgs[1].Arch != "" {
		t.Fatal("lost or inferred dpkg architecture")
	}
	if _, ok := names["removed-thing"]; ok {
		t.Fatal("a package in config-files state was reported as installed")
	}
	if names["openssl"] != "3.0.20-1~deb12u2" {
		t.Fatalf("openssl version = %q", names["openssl"])
	}
}

func TestDpkgCarriesTheSourcePackage(t *testing.T) {
	pkgs, _ := dpkgStatus(strings.NewReader(dpkgSample))
	by := map[string]struct{ src, srcVer string }{}
	for _, p := range pkgs {
		by[p.Name] = struct{ src, srcVer string }{p.SourceName, p.SourceVersion}
	}
	// Distro advisories are written against source packages, so a binary that
	// comes from a differently named source has to carry it.
	if got := by["libgcc-s1"].src; got != "gcc-12" {
		t.Fatalf("libgcc-s1 source = %q, want gcc-12", got)
	}
	// "name (version)" form.
	if got := by["openssl"]; got.src != "openssl" || got.srcVer != "3.0.20-1~deb12u2" {
		t.Fatalf("openssl source = %+v", got)
	}
	// No Source field means the binary name is the source name.
	if got := by["coreutils"].src; got != "coreutils" {
		t.Fatalf("coreutils source = %q, want coreutils", got)
	}
}

const apkSample = `C:Q1eVpkasdf==
P:musl
V:1.2.4-r2
A:x86_64
o:musl

C:Q1abc==
P:musl-utils
V:1.2.4-r2
o:musl

C:Q1def==
P:busybox
V:1.36.1-r5
o:busybox
`

func TestApkParsesPackagesAndOrigins(t *testing.T) {
	pkgs, err := apkInstalled(strings.NewReader(apkSample))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 3 {
		t.Fatalf("packages = %d, want 3", len(pkgs))
	}
	if pkgs[0].Arch != "x86_64" || pkgs[1].Arch != "" {
		t.Fatal("lost or inferred apk architecture")
	}
	var utils bool
	for _, p := range pkgs {
		if p.Name == "musl-utils" {
			utils = true
			if p.SourceName != "musl" {
				t.Fatalf("musl-utils origin = %q, want musl", p.SourceName)
			}
			if p.Version != "1.2.4-r2" || p.Type != "apk" {
				t.Fatalf("musl-utils = %+v", p)
			}
			if p.PURL != "pkg:apk/alpine/musl-utils@1.2.4-r2" {
				t.Fatalf("purl = %q", p.PURL)
			}
		}
	}
	if !utils {
		t.Fatal("musl-utils missing")
	}
}

func TestNodeLockfileV3ReadsInstalledPackagesAndSkipsDevDependencies(t *testing.T) {
	lock := `{
	  "lockfileVersion": 3,
	  "packages": {
	    "": {"name": "app", "version": "1.0.0"},
	    "node_modules/lodash": {"version": "4.17.20"},
	    "node_modules/jest": {"version": "29.0.0", "dev": true},
	    "node_modules/a/node_modules/b": {"version": "2.0.0"}
	  }
	}`
	pkgs, err := nodeLockfile(strings.NewReader(lock), "app/package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range pkgs {
		got[p.Name] = p.Version
	}
	if got["lodash"] != "4.17.20" {
		t.Fatalf("lodash = %q", got["lodash"])
	}
	if _, ok := got["jest"]; ok {
		t.Fatal("a dev dependency was reported; it is not in the runtime image")
	}
	if got["b"] != "2.0.0" {
		t.Fatalf("nested dependency not read: %v", got)
	}
	if _, ok := got["app"]; ok {
		t.Fatal("the root project was reported as a dependency of itself")
	}
}

func TestNodeLockfileV1FallsBackToTheDependencyTree(t *testing.T) {
	lock := `{"lockfileVersion": 1, "dependencies": {"minimist": {"version": "1.2.5"}}}`
	pkgs, err := nodeLockfile(strings.NewReader(lock), "package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "minimist" {
		t.Fatalf("packages = %+v", pkgs)
	}
}

func TestPythonMetadataStopsAtTheDescription(t *testing.T) {
	meta := "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.1\nSummary: HTTP for Humans\n\nName: not-a-package\nVersion: 9.9.9\n"
	pkgs, err := pythonMetadata(strings.NewReader(meta), "usr/lib/python3/site-packages/requests-2.19.1.dist-info/METADATA")
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("packages = %d, want 1: the body after the headers is prose, not metadata", len(pkgs))
	}
	if pkgs[0].Name != "requests" || pkgs[0].Version != "2.19.1" {
		t.Fatalf("package = %+v", pkgs[0])
	}
	if pkgs[0].PURL != "pkg:pypi/requests@2.19.1" {
		t.Fatalf("purl = %q", pkgs[0].PURL)
	}
}

func TestOSReleaseIdentifiesTheDistro(t *testing.T) {
	id, ver := osRelease(`PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
`)
	if id != "debian" || ver != "12" {
		t.Fatalf("os-release = %q %q", id, ver)
	}
}

func TestDpkgMarksEssentialPackages(t *testing.T) {
	pkgs, err := dpkgStatus(strings.NewReader("Package: libc6\nStatus: install ok installed\nPriority: optional\nVersion: 2.36-9\nSource: glibc\n\n" +
		"Package: dash\nEssential: yes\nStatus: install ok installed\nVersion: 0.5.12-2\n\n" +
		"Package: tzdata\nStatus: install ok installed\nPriority: required\nVersion: 2024a\n\n" +
		"Package: curl\nStatus: install ok installed\nPriority: optional\nVersion: 7.88\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range pkgs {
		got[p.Name] = p.Essential
	}
	if !got["dash"] || !got["tzdata"] || got["curl"] || got["libc6"] {
		t.Errorf("essential = %v", got)
	}
}
