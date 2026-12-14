package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// PackageExport pins the raw bytes separately from the VM management record.
type PackageExport struct {
	Format string `json:"format"`
	Digest string `json:"sha256"`
}

func (e PackageExport) valid(os string) bool {
	return validDigest(e.Digest) && (os == "linux" && (e.Format == "dpkg-query" || e.Format == "dpkg-status" || e.Format == "rpm-query") || os == "windows" && e.Format == "windows-dism")
}

var (
	debName       = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+:[a-z0-9][a-z0-9-]*$`)
	debVersion    = regexp.MustCompile(`^[0-9][a-zA-Z0-9.+:~-]*$`)
	dismName      = regexp.MustCompile(`^[A-Za-z0-9_.-]+~[0-9A-Fa-f]{16}~[A-Za-z0-9_-]+~[A-Za-z0-9_-]*$`)
	dottedVersion = regexp.MustCompile(`^[0-9]+([.][0-9]+){1,7}$`)
)

// Never treat an interrupted install, an unknown state or a duplicate
// identity as a complete exported inventory. No package manager is invoked.
func (e *guestExport) readPackages(r io.Reader) bool {
	ref := e.Export
	if r == nil || ref == nil || !ref.valid(e.OS) || e.Packages != nil {
		return false
	}
	raw, err := boundedRead(r, 4<<20)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != ref.Digest {
		return false
	}
	seen := map[string]bool{}
	switch ref.Format {
	case "dpkg-status":
		if !e.statusFile(raw, seen) {
			return false
		}
	case "rpm-query":
		if !bytes.HasSuffix(raw, []byte("\n")) || bytes.Count(raw, []byte("\n")) > 10000 {
			return false
		}
		for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
			name, version, ok := strings.Cut(line, "\t")
			if !ok || !label(name) || !label(version) || !rpmPackage.MatchString(name) || !rpmEVR.MatchString(version) || seen[line] {
				return false
			}
			seen[line] = true
			e.Packages = append(e.Packages, installed{name, version})
		}
	case "dpkg-query":
		if !bytes.HasSuffix(raw, []byte("\n")) || bytes.Count(raw, []byte("\n")) > 10000 {
			return false
		}
		for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
			cols := strings.SplitN(line, "\t", 5)
			if len(cols) != 4 || !label(cols[0]) || !debName.MatchString(cols[0]) || seen[cols[0]] || cols[3] != "ok" {
				return false
			}
			seen[cols[0]] = true
			switch cols[2] {
			case "config-files", "not-installed":
				continue
			case "installed":
				if !label(cols[1]) || !debVersion.MatchString(cols[1]) {
					return false
				}
				e.Packages = append(e.Packages, installed{cols[0], cols[1]})
			default:
				return false
			}
		}
	case "windows-dism":
		var rows []struct {
			Identity string `json:"PackageName"`
			State    string `json:"PackageState"`
		}
		if checkComplexity(raw) != nil || json.Unmarshal(raw, &rows, json.RejectUnknownMembers(true)) != nil || len(rows) > 10000 {
			return false
		}
		for _, row := range rows {
			id := row.Identity
			last := strings.LastIndexByte(id, '~')
			if !label(id) || last < 1 || !dismName.MatchString(id[:last]) || !dottedVersion.MatchString(id[last+1:]) || seen[strings.ToLower(id)] {
				return false
			}
			seen[strings.ToLower(id)] = true
			switch row.State {
			case "Superseded", "Staged", "NotPresent":
				continue
			case "Installed":
				e.Packages = append(e.Packages, installed{id[:last], id[last+1:]})
			default:
				return false
			}
		}
	}
	e.omitted = len(seen) - len(e.Packages)
	return len(e.Packages) > 0
}

// InstalledDebian exports only installed name, architecture and version
// columns. Descriptions, contacts and paths never leave the collector.
func InstalledDebian(status []byte) ([]byte, error) {
	if len(status) > 4<<20 {
		return nil, invalidPosture
	}
	g := guestExport{OS: "linux", Export: &PackageExport{"dpkg-status", fmt.Sprintf("%x", sha256.Sum256(status))}}
	if !g.readPackages(bytes.NewReader(status)) {
		return nil, invalidPosture
	}
	var b bytes.Buffer
	for _, pkg := range g.Packages {
		fmt.Fprintf(&b, "%s\t%s\tinstalled\tok\n", pkg.Name, pkg.Version)
	}
	return b.Bytes(), nil
}
