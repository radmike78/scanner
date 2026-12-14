// Package rpmdb reads the installed-package database of an rpm-based image
// without running rpm: the SQLite database of RHEL 9, Fedora 33+ and their
// rebuilds, the Berkeley DB hash file of RHEL 7 and 8, and the NDB file of
// SUSE. Every format is parsed from bytes that came out of an image someone
// else built, so every offset is bounds-checked and every chain of pages is
// guarded against loops.
package rpmdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Package is one installed rpm.
type Package struct {
	Name    string
	Epoch   *int // nil when the package has no epoch, which rpm treats as 0
	Version string
	Release string
	Arch    string
	// SourceRPM is the source package file, e.g. openssl-3.0.7-27.el9.src.rpm.
	SourceRPM string
	// Modularity is the module stream a package came from on RHEL 8
	// (nodejs:18:8090020231019152822:a75119d5); empty otherwise.
	Modularity string
	Vendor     string
	License    string
	// Files are the paths the package owns, absolute.
	Files []string
}

// EVR is the package's [epoch:]version-release, the string advisories quote.
func (p Package) EVR() string {
	vr := p.Version + "-" + p.Release
	if p.Epoch != nil {
		return strconv.Itoa(*p.Epoch) + ":" + vr
	}
	return vr
}

// SourceName is the name part of SourceRPM.
func (p Package) SourceName() string {
	n, _, _ := splitSourceRPM(p.SourceRPM)
	return n
}

// SourceEVR is the [epoch:]version-release of the source package. A binary
// and its source share the epoch.
func (p Package) SourceEVR() string {
	_, v, r := splitSourceRPM(p.SourceRPM)
	if v == "" {
		return ""
	}
	if p.Epoch != nil {
		return strconv.Itoa(*p.Epoch) + ":" + v + "-" + r
	}
	return v + "-" + r
}

// splitSourceRPM splits name-version-release.src.rpm. Names may contain
// hyphens; version and release may not, so the last two hyphens divide it.
func splitSourceRPM(s string) (name, version, release string) {
	s = strings.TrimSuffix(s, ".rpm")
	s = strings.TrimSuffix(strings.TrimSuffix(s, ".src"), ".nosrc")
	r := strings.LastIndexByte(s, '-')
	if r <= 0 {
		return "", "", ""
	}
	v := strings.LastIndexByte(s[:r], '-')
	if v <= 0 {
		return "", "", ""
	}
	return s[:v], s[v+1 : r], s[r+1:]
}

// Header tags this reader uses (rpmtag.h).
const (
	tagName       = 1000
	tagVersion    = 1001
	tagRelease    = 1002
	tagEpoch      = 1003
	tagVendor     = 1011
	tagLicense    = 1014
	tagArch       = 1022
	tagSourceRPM  = 1044
	tagModularity = 5096
	tagOldFiles   = 1027
	tagDirIndexes = 1116
	tagBasenames  = 1117
	tagDirNames   = 1118
)

// Header data types (rpmtag.h).
const (
	typeInt32       = 4
	typeString      = 6
	typeStringArray = 8
	typeI18NString  = 9
)

// maxHeader bounds one header blob. The largest real headers (kernel-core,
// with tens of thousands of files) are a few megabytes.
const maxHeader = 64 << 20

// ParseHeader reads the fields Krino needs from a header blob as stored in
// the database: a big-endian index count and data length, the index entries,
// then the data.
func ParseHeader(blob []byte) (Package, error) {
	if len(blob) < 8 {
		return Package{}, errors.New("header too short")
	}
	il := binary.BigEndian.Uint32(blob[0:4])
	dl := binary.BigEndian.Uint32(blob[4:8])
	if il == 0 || il > 1<<20 || dl > maxHeader {
		return Package{}, fmt.Errorf("implausible header: %d entries, %d bytes", il, dl)
	}
	dataStart := 8 + uint64(il)*16
	if dataStart+uint64(dl) > uint64(len(blob)) {
		return Package{}, errors.New("header truncated")
	}
	data := blob[dataStart : dataStart+uint64(dl)]

	var (
		p                   Package
		basenames, dirnames []string
		dirIndexes          []uint32
		oldFiles            []string
	)
	for i := uint64(0); i < uint64(il); i++ {
		e := blob[8+i*16 : 8+i*16+16]
		tag := binary.BigEndian.Uint32(e[0:4])
		typ := binary.BigEndian.Uint32(e[4:8])
		off := binary.BigEndian.Uint32(e[8:12])
		count := binary.BigEndian.Uint32(e[12:16])
		if uint64(off) >= uint64(len(data)) {
			continue
		}
		switch tag {
		case tagName, tagVersion, tagRelease, tagArch, tagSourceRPM, tagModularity, tagVendor, tagLicense:
			if typ != typeString && typ != typeI18NString && typ != typeStringArray {
				continue
			}
			s := cString(data[off:])
			switch tag {
			case tagName:
				p.Name = s
			case tagVersion:
				p.Version = s
			case tagRelease:
				p.Release = s
			case tagArch:
				p.Arch = s
			case tagSourceRPM:
				p.SourceRPM = s
			case tagModularity:
				p.Modularity = s
			case tagVendor:
				p.Vendor = s
			case tagLicense:
				p.License = s
			}
		case tagBasenames, tagDirNames, tagOldFiles:
			if typ != typeStringArray {
				continue
			}
			arr := stringArray(data[off:], count)
			switch tag {
			case tagBasenames:
				basenames = arr
			case tagDirNames:
				dirnames = arr
			default:
				oldFiles = arr
			}
		case tagDirIndexes:
			if typ != typeInt32 || uint64(off)+4*uint64(count) > uint64(len(data)) {
				continue
			}
			dirIndexes = make([]uint32, count)
			for k := range dirIndexes {
				dirIndexes[k] = binary.BigEndian.Uint32(data[off+uint32(4*k):])
			}
		case tagEpoch:
			if typ != typeInt32 || count < 1 || uint64(off)+4 > uint64(len(data)) {
				continue
			}
			var epoch int32
			if _, err := binary.Decode(data[off:off+4], binary.BigEndian, &epoch); err != nil {
				return Package{}, err
			}
			ep := int(epoch)
			p.Epoch = &ep
		}
	}
	if p.Name == "" || p.Version == "" {
		return Package{}, errors.New("header has no name or version")
	}
	if len(basenames) == len(dirIndexes) {
		for k, b := range basenames {
			if uint64(dirIndexes[k]) < uint64(len(dirnames)) {
				p.Files = append(p.Files, dirnames[dirIndexes[k]]+b)
			}
		}
	} else if len(oldFiles) > 0 {
		p.Files = oldFiles
	}
	return p, nil
}

// stringArray reads count NUL-terminated strings. It stops at the end of
// the data rather than trusting count.
func stringArray(b []byte, count uint32) []string {
	var out []string
	for n := uint32(0); n < count && len(b) > 0; n++ {
		i := 0
		for i < len(b) && b[i] != 0 {
			i++
		}
		out = append(out, string(b[:i]))
		if i >= len(b) {
			break
		}
		b = b[i+1:]
	}
	return out
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// Read detects the database format from its file name and returns the
// installed packages. files maps base names (rpmdb.sqlite, rpmdb.sqlite-wal,
// Packages, Packages.db) to their contents.
//
// gpg-pubkey entries are imported signing keys, not software, and are left
// out.
func Read(files map[string][]byte) ([]Package, string, error) {
	var (
		blobs  [][]byte
		format string
		err    error
	)
	switch {
	case files["rpmdb.sqlite"] != nil:
		format = "sqlite"
		blobs, err = sqliteBlobs(files["rpmdb.sqlite"], files["rpmdb.sqlite-wal"])
	case files["Packages.db"] != nil:
		format = "ndb"
		blobs, err = ndbBlobs(files["Packages.db"])
	case files["Packages"] != nil:
		format = "bdb"
		blobs, err = bdbBlobs(files["Packages"])
	default:
		return nil, "", errors.New("no rpm database file found")
	}
	if err != nil {
		return nil, format, fmt.Errorf("rpm %s database: %w", format, err)
	}
	var out []Package
	bad := 0
	for _, b := range blobs {
		p, err := ParseHeader(b)
		if err != nil {
			bad++
			continue
		}
		if p.Name == "gpg-pubkey" {
			continue
		}
		out = append(out, p)
	}
	if bad > 0 && len(out) == 0 {
		return nil, format, fmt.Errorf("rpm %s database: none of %d headers could be read", format, bad)
	}
	if bad > 0 {
		return out, format, fmt.Errorf("rpm %s database: %d of %d headers could not be read", format, bad, len(blobs))
	}
	return out, format, nil
}
