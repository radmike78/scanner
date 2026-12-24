package collect

import (
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
)

const nodeHeader = `#ifndef SRC_NODE_VERSION_H_
#define NODE_MAJOR_VERSION 20
#define NODE_MINOR_VERSION 11
#define NODE_PATCH_VERSION 0
#define NODE_VERSION_IS_LTS 1
`
const pyHeader = `/* Values for PY_RELEASE_LEVEL */
#define PY_MAJOR_VERSION        3
#define PY_VERSION              "3.12.4"
`
const javaRelease = `IMPLEMENTOR="Eclipse Adoptium"
IMPLEMENTOR_VERSION="Temurin-17.0.9+9"
JAVA_RUNTIME_VERSION="17.0.9+9"
JAVA_VERSION="17.0.9"
OS_NAME="Linux"
`

// The official Node.js, Python and Java images unpack their runtime under
// /usr/local or /opt. No package database lists it; its own version file
// does.
func TestRuntimesAreFoundByTheirOwnVersionFiles(t *testing.T) {
	files := map[string][]byte{
		"usr/local/include/node/node_version.h":     []byte(nodeHeader),
		"usr/local/include/python3.12/patchlevel.h": []byte(pyHeader),
		"opt/java/openjdk/release":                  []byte(javaRelease),
		"usr/local/go/VERSION":                      []byte("go1.22.4\ntime 2024-05-30T19:26:07Z\n"),
		"opt/corretto/release":                      []byte("IMPLEMENTOR=\"Amazon.com Inc.\"\nJAVA_VERSION=\"1.8.0_392\"\n"),
		"opt/unknown/jdk/release":                   []byte("JAVA_VERSION=\"21.0.1\"\n"),
		// The distribution's own Python: its package owns the header.
		"usr/include/python3.11/patchlevel.h": []byte("#define PY_VERSION \"3.11.2\"\n"),
		// Not runtimes, whatever they are called.
		"opt/app/release":               []byte("VERSION=\"4.2\"\n"),
		"usr/local/include/node/zlib.h": []byte("#define NODE_MAJOR_VERSION 1\n"),
		"usr/local/broken/release":      []byte("JAVA_VERSION=\"$(rm -rf /)\"\n"),
	}
	for p := range files {
		want := p != "usr/local/include/node/zlib.h"
		if runtimeMarker(p) != want {
			t.Errorf("runtimeMarker(%s) = %v", p, !want)
		}
	}
	for _, p := range []string{"release", "home/app/release", "opt/a/b/c/d/release", "var/lib/dpkg/status", "usr/local/include/node/node.h", "usr/share/doc/python3.12/patchlevel.h"} {
		if runtimeMarker(p) {
			t.Errorf("%s is taken for a runtime's version file", p)
		}
	}
	a := &asset.Asset{}
	runtimeInventory(a, files, map[string]string{"usr/include/python3.11/patchlevel.h": "deb:libpython3.11-dev"})
	got := map[string]asset.Package{}
	for _, p := range a.Packages {
		if p.Type != asset.TypeRuntime || p.Origin != asset.OriginImage {
			t.Errorf("%+v is not recorded as a runtime in the image", p)
		}
		got[p.Name+" "+p.Version] = p
	}
	for name, where := range map[string]string{"node 20.11.0": "/usr/local", "python 3.12.4": "/usr/local", "eclipse-temurin 17.0.9": "/opt/java/openjdk",
		"go 1.22.4": "/usr/local/go", "amazon-corretto 1.8.0_392": "/opt/corretto", "openjdk 21.0.1": "/opt/unknown/jdk"} {
		p, ok := got[name]
		if !ok {
			t.Errorf("%s was not found: %v", name, got)
			continue
		}
		if len(p.Locations) != 1 || p.Locations[0] != where {
			t.Errorf("%s is said to be in %v", name, p.Locations)
		}
	}
	if len(got) != 6 {
		t.Errorf("found %d: %v", len(got), got)
	}
	if got["node 20.11.0"].PURL != "pkg:generic/node@20.11.0" {
		t.Errorf("purl = %s", got["node 20.11.0"].PURL)
	}
}
