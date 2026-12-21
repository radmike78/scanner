// Package collect turns a container image into inventory.
//
// It pulls over the OCI distribution spec — no daemon, no socket, no local
// engine — walks the layers in order, and reads the package databases it finds.
// Layer order matters: a file in a later layer replaces the same path in an
// earlier one, and a whiteout marker deletes it, so the flattened view has to
// be built rather than assumed.
package collect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
)

// dpkgStatus parses /var/lib/dpkg/status, the Debian and Ubuntu package
// database. It is a sequence of RFC822-ish stanzas separated by blank lines.
//
// Two details decide whether the output is usable. Only packages whose Status
// field says "install ok installed" are really present — a purged package
// leaves its stanza behind with a different status, and reporting it produces
// findings for software that is not there. And the Source field carries the
// source package name, which is what distro advisories are written against;
// matching binary package names against advisories is how backport blindness
// starts.
func dpkgStatus(r io.Reader) ([]asset.Package, error) {
	var out []asset.Package
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)

	fields := map[string]string{}
	flush := func() {
		defer func() { fields = map[string]string{} }()
		if fields["Package"] == "" || fields["Version"] == "" {
			return
		}
		if st := fields["Status"]; st != "" && !strings.Contains(st, " installed") {
			return
		}
		p := asset.Package{
			Name:    fields["Package"],
			Arch:    fields["Architecture"],
			Version: fields["Version"],
			Type:    "deb",
			Origin:  asset.OriginImage,
		}
		p.SourceName, p.SourceVersion = splitSource(fields["Source"], p.Name, p.Version)
		p.Essential = strings.EqualFold(fields["Essential"], "yes") || strings.EqualFold(fields["Priority"], "required")
		p.PURL = fmt.Sprintf("pkg:deb/%s@%s", p.Name, p.Version)
		p.ID = p.Type + ":" + p.Name + ":" + p.Version
		out = append(out, p)
	}

	var lastKey string
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.TrimSpace(line) == "":
			flush()
			lastKey = ""
		case line[0] == ' ' || line[0] == '\t':
			// Continuation of the previous field; only Description uses these,
			// and we do not need it.
			_ = lastKey
		default:
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			lastKey = k
			fields[k] = strings.TrimSpace(v)
		}
	}
	flush()
	return out, sc.Err()
}

// splitSource reads the dpkg Source field, which is either "name" or
// "name (version)" when the source version differs from the binary version.
func splitSource(field, name, version string) (string, string) {
	if field == "" {
		return name, version
	}
	if i := strings.Index(field, "("); i > 0 {
		src := strings.TrimSpace(field[:i])
		ver := strings.TrimSuffix(strings.TrimSpace(field[i+1:]), ")")
		return src, ver
	}
	return strings.TrimSpace(field), version
}

// apkInstalled parses /lib/apk/db/installed, Alpine's package database: one
// letter-keyed field per line, stanzas separated by blank lines. P is the
// package, V the version, o the origin (source) package.
func apkInstalled(r io.Reader) ([]asset.Package, error) {
	var out []asset.Package
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)

	cur := map[byte]string{}
	flush := func() {
		defer func() { cur = map[byte]string{} }()
		if cur['P'] == "" || cur['V'] == "" {
			return
		}
		p := asset.Package{
			Name:       cur['P'],
			Arch:       cur['A'],
			Version:    cur['V'],
			Type:       "apk",
			Origin:     asset.OriginImage,
			SourceName: cur['P'],
		}
		if o := cur['o']; o != "" {
			p.SourceName = o
		}
		p.SourceVersion = p.Version
		p.PURL = fmt.Sprintf("pkg:apk/alpine/%s@%s", p.Name, p.Version)
		p.ID = p.Type + ":" + p.Name + ":" + p.Version
		out = append(out, p)
	}

	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		cur[line[0]] = line[2:]
	}
	flush()
	return out, sc.Err()
}

// nodeLockfile parses package-lock.json. Version 2 and 3 use the "packages"
// map keyed by path, which is the one that reflects what is actually installed;
// version 1's "dependencies" tree is read as a fallback.
func nodeLockfile(r io.Reader, at string) ([]asset.Package, error) {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
			Name    string `json:"name"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"dependencies"`
	}
	if err := json.NewDecoder(r).Decode(&lock); err != nil {
		return nil, err
	}

	var out []asset.Package
	add := func(name, version string, dev bool) {
		if name == "" || version == "" || dev {
			return
		}
		p := asset.Package{
			Name: name, Version: version, Type: "npm", Origin: asset.OriginImage,
			PURL:      "pkg:npm/" + name + "@" + version,
			Locations: []string{at},
		}
		p.ID = p.Type + ":" + name + ":" + version
		out = append(out, p)
	}

	for _, key := range slices.Sorted(maps.Keys(lock.Packages)) {
		v := lock.Packages[key]
		if key == "" {
			continue // the root project itself
		}
		name := v.Name
		if name == "" {
			// Keys look like "node_modules/foo" or "node_modules/a/node_modules/b";
			// the package is whatever follows the last node_modules segment.
			if i := strings.LastIndex(key, "node_modules/"); i >= 0 {
				name = key[i+len("node_modules/"):]
			} else {
				name = key
			}
		}
		add(name, v.Version, v.Dev)
	}
	if len(out) == 0 {
		for _, name := range slices.Sorted(maps.Keys(lock.Dependencies)) {
			v := lock.Dependencies[name]
			add(name, v.Version, v.Dev)
		}
	}
	return out, nil
}

// pythonMetadata parses a dist-info METADATA file, which is what is actually
// installed in the image — unlike requirements.txt, which records what someone
// asked for and is often unpinned.
func pythonMetadata(r io.Reader, at string) ([]asset.Package, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	var name, version string
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break // headers end at the first blank line; the rest is the description
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "name":
			name = strings.TrimSpace(v)
		case "version":
			version = strings.TrimSpace(v)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if name == "" || version == "" {
		return nil, nil
	}
	p := asset.Package{
		Name: name, Version: version, Type: "python", Origin: asset.OriginImage,
		PURL:      "pkg:pypi/" + strings.ToLower(name) + "@" + version,
		Locations: []string{path.Dir(at)},
	}
	p.ID = p.Type + ":" + name + ":" + version
	return []asset.Package{p}, nil
}
