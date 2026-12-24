package collect

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
)

// A language runtime is often in an image without any package manager
// having put it there: the official Node.js, Python and Java images build
// or unpack theirs under /usr/local or /opt. No package database lists
// it, so a scanner that reads only package databases reports an image
// built on a years-old runtime as having nothing to say about it.
//
// Each of these runtimes leaves a small file that states its version.
// Those files are read here. A runtime the distribution installed has an
// OS package that owns that file, and is left to that package.

// maxRuntimeMarker bounds one such file. Real ones are a few kilobytes.
const maxRuntimeMarker = 256 << 10

var pythonHeader = regexp.MustCompile(`(^|/)include/python[0-9]+\.[0-9]+[a-z]*/patchlevel\.h$`)

// runtimeMarker reports whether a path is a file that states the version
// of a language runtime.
func runtimeMarker(p string) bool {
	switch {
	case strings.HasSuffix(p, "include/node/node_version.h"):
		return true
	case pythonHeader.MatchString(p):
		return true
	case p == "usr/local/go/VERSION":
		return true
	case path.Base(p) == "release":
		return javaHome(path.Dir(p))
	}
	return false
}

// javaHome reports whether a directory is where a Java runtime is usually
// unpacked: a file called "release" means something only there.
func javaHome(dir string) bool {
	for _, root := range []string{"opt/", "usr/lib/jvm/", "usr/local/", "usr/java/", "usr/lib64/jvm/"} {
		if rest, ok := strings.CutPrefix(dir, root); ok && rest != "" && strings.Count(rest, "/") <= 2 {
			return true
		}
	}
	return false
}

var (
	nodeDefine   = regexp.MustCompile(`(?m)^#define\s+NODE_(MAJOR|MINOR|PATCH)_VERSION\s+([0-9]+)\s*$`)
	pythonDefine = regexp.MustCompile(`(?m)^#define\s+PY_VERSION\s+"([0-9][0-9A-Za-z.+]*)"`)
	releaseLine  = regexp.MustCompile(`(?m)^([A-Z_]+)="?([^"\r\n]*)"?\s*$`)
	goRelease    = regexp.MustCompile(`^go([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:rc|beta)[0-9]+)?)\b`)
	plainVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z._+-]{0,40}$`)
)

// javaVendors gives each Java runtime the name its maker publishes
// support dates under, from what the runtime's release file calls its
// implementor.
var javaVendors = []struct{ says, name string }{
	{"adoptium", "eclipse-temurin"}, {"temurin", "eclipse-temurin"}, {"adoptopenjdk", "eclipse-temurin"},
	{"amazon", "amazon-corretto"}, {"azul", "azul-zulu"}, {"microsoft", "microsoft-build-of-openjdk"},
	{"red hat", "redhat-build-of-openjdk"}, {"bellsoft", "bellsoft-liberica"}, {"sap", "sapmachine"},
	{"ibm", "ibm-semeru-runtime"}, {"graalvm", "graalvm-ce"}, {"oracle", "oracle-jdk"},
}

// runtimeInventory adds the language runtimes found by their version
// files. owners says which OS package installed each file, when one did.
func runtimeInventory(a *asset.Asset, files map[string][]byte, owners map[string]string) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if runtimeMarker(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	seen := map[string]bool{}
	for _, p := range paths {
		if owners[p] != "" {
			continue // the distribution's package is what is reported
		}
		b := string(files[p])
		name, version, home := "", "", ""
		switch {
		case strings.HasSuffix(p, "include/node/node_version.h"):
			parts := map[string]string{}
			for _, m := range nodeDefine.FindAllStringSubmatch(b, -1) {
				parts[m[1]] = m[2]
			}
			if parts["MAJOR"] != "" && parts["MINOR"] != "" && parts["PATCH"] != "" {
				name, version = "node", parts["MAJOR"]+"."+parts["MINOR"]+"."+parts["PATCH"]
			}
			home = strings.TrimSuffix(p, "include/node/node_version.h")
		case pythonHeader.MatchString(p):
			if m := pythonDefine.FindStringSubmatch(b); m != nil {
				name, version = "python", m[1]
			}
			home = p[:strings.LastIndex(p, "include/python")]
		case p == "usr/local/go/VERSION":
			if m := goRelease.FindStringSubmatch(strings.TrimSpace(b)); m != nil {
				name, version = "go", m[1]
			}
			home = "usr/local/go/"
		default:
			said := map[string]string{}
			for _, m := range releaseLine.FindAllStringSubmatch(b, -1) {
				said[m[1]] = strings.TrimSpace(m[2])
			}
			version = said["JAVA_VERSION"]
			if version == "" {
				continue // some other program's file called release
			}
			name = "openjdk"
			vendor := strings.ToLower(said["IMPLEMENTOR"] + " " + said["IMPLEMENTOR_VERSION"])
			for _, v := range javaVendors {
				if strings.Contains(vendor, v.says) {
					name = v.name
					break
				}
			}
			home = path.Dir(p) + "/"
		}
		if name == "" || !plainVersion.MatchString(version) {
			continue
		}
		if home == "" {
			home = "/"
		}
		// A debug build or a second set of headers for the same runtime
		// is the same runtime.
		if key := name + "@" + version; seen[key] {
			continue
		} else {
			seen[key] = true
		}
		a.Packages = append(a.Packages, asset.Package{
			ID:        "runtime:" + name + ":" + version,
			Name:      name,
			Version:   version,
			Type:      asset.TypeRuntime,
			PURL:      fmt.Sprintf("pkg:generic/%s@%s", name, version),
			Origin:    asset.OriginImage,
			Locations: []string{"/" + strings.TrimSuffix(home, "/")},
		})
	}
}
