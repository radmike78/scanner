// Package redhatoval reads the part of Red Hat's OVAL definitions that
// says which packages are affected by a vulnerability Red Hat has not
// fixed: https://security.access.redhat.com/data/oval/v2/.
//
// Red Hat publishes the same facts as VEX, and the two do not always
// agree. VEX names what is affected by source package. The definitions
// name the exact binary packages and, where it matters, the module stream
// they belong to, which makes them the more exact of the two: a flaw in
// the Python 3.8 module names python38-six, and says nothing about the
// python3-six that every RHEL 8 system has from the same-named source.
// A few vulnerabilities are in the definitions before any VEX file is
// published for them.
//
// The definitions for one RHEL release are one file of several hundred
// megabytes. Only its unfixed definitions are kept, as a small index.
package redhatoval

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

// BaseURL is where Red Hat publishes the definitions. A var for tests.
var BaseURL = "https://security.access.redhat.com/data/oval/v2/"

// maxDownload bounds one release's file as it is downloaded, and maxIndex
// the index kept from it.
const (
	maxDownload = 256 << 20
	maxIndex    = 64 << 20
)

// Majors are the RHEL releases Red Hat publishes unfixed definitions for.
var majors = regexp.MustCompile(`^(?:[6-9]|1[0-9])$`)

// Def is one vulnerability Red Hat has not fixed in one RHEL release.
type Def struct {
	CVE    string `json:"c"`
	Title  string `json:"t,omitempty"`
	Impact string `json:"i,omitempty"`
	CVSS   string `json:"v,omitempty"`
	// States gives Red Hat's resolution for each component it names, by
	// source package: Affected, Fix deferred, Will not fix, Out of
	// support scope, Under investigation.
	States map[string]string `json:"s,omitempty"`
	// Groups are the binary packages it applies to, by module stream:
	// "" for packages outside any module.
	Groups map[string][]string `json:"g"`
}

// Index is the unfixed definitions of one RHEL release.
type Index struct {
	Major   string    `json:"major"`
	Fetched time.Time `json:"fetched"`
	// Stamp is what the server said identifies the file it was built
	// from, so an unchanged file is not downloaded again.
	Stamp string `json:"stamp,omitempty"`
	Defs  []Def  `json:"defs"`

	byPackage map[string][]int
	byCVE     map[string][]int
}

// Ref is one definition as it applies to one binary package.
type Ref struct {
	Def
	// Module is the module stream the package has to be in, or "".
	Module string
}

func (ix *Index) build() {
	ix.byPackage, ix.byCVE = map[string][]int{}, map[string][]int{}
	for i, d := range ix.Defs {
		ix.byCVE[d.CVE] = append(ix.byCVE[d.CVE], i)
		seen := map[string]bool{}
		for _, names := range d.Groups {
			for _, n := range names {
				if !seen[n] {
					seen[n] = true
					ix.byPackage[n] = append(ix.byPackage[n], i)
				}
			}
		}
	}
}

// NewIndex makes an index of definitions for one RHEL release.
func NewIndex(major string, defs []Def) *Index {
	ix := &Index{Major: major, Fetched: time.Now().UTC(), Defs: defs}
	ix.build()
	return ix
}

// Has reports whether the definitions speak about a CVE at all.
func (ix *Index) Has(cve string) bool { return ix != nil && len(ix.byCVE[cve]) > 0 }

// Len is the number of unfixed definitions.
func (ix *Index) Len() int {
	if ix == nil {
		return 0
	}
	return len(ix.Defs)
}

// Lookup returns the unfixed definitions that name a binary package.
// module is the stream the installed package belongs to, as rpm records
// it ("python38:3.8:…"), or "".
func (ix *Index) Lookup(name, module string) []Ref {
	if ix == nil {
		return nil
	}
	var out []Ref
	for _, i := range ix.byPackage[name] {
		d := ix.Defs[i]
		for stream, names := range d.Groups {
			// A definition that names a stream is about that stream's
			// builds. One that names none is about the package by name,
			// whatever it was built in: that is how the definition
			// itself is written.
			if stream != "" && module != stream && !strings.HasPrefix(module, stream+":") {
				continue
			}
			for _, n := range names {
				if n == name {
					out = append(out, Ref{Def: d, Module: stream})
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out
}

// State is Red Hat's resolution for a package in a definition, looked up
// by the names it may be listed under. A definition with one resolution
// for everything gives that.
func (d Def) State(names ...string) string {
	for _, n := range names {
		if s := d.States[n]; s != "" {
			return s
		}
	}
	only := ""
	for _, s := range d.States {
		if only != "" && s != only {
			return "Affected"
		}
		only = s
	}
	if only == "" {
		return "Affected"
	}
	return only
}

func fileName(major string) string { return "redhat-oval-" + major + ".json.gz" }

// Load reads the index for a RHEL release from dir. No index is not an
// error: it returns nil.
func Load(dir, major string) (*Index, error) {
	if !majors.MatchString(major) {
		return nil, nil
	}
	// Read the way Krino reads every file it keeps: a regular file of a
	// bounded size, and nothing else.
	packed, err := fileguard.Read(filepath.Join(dir, fileName(major)), maxIndex, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxIndex+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxIndex {
		return nil, errors.New("the index of Red Hat's definitions is larger than Krino reads")
	}
	var ix Index
	if err := json.Unmarshal(raw, &ix); err != nil {
		return nil, err
	}
	if ix.Major != major {
		return nil, fmt.Errorf("the index of Red Hat's definitions is for RHEL %s, not %s", ix.Major, major)
	}
	ix.build()
	return &ix, nil
}

func (ix *Index) save(dir string) error {
	raw, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	return fileguard.Replace(filepath.Join(dir, fileName(ix.Major)), func(w io.Writer) error {
		zw := gzip.NewWriter(w)
		if _, err := zw.Write(raw); err != nil {
			return err
		}
		return zw.Close()
	})
}

// Options configure Update.
type Options struct {
	Client *http.Client
	// MaxAge is how old an index may be before the server is asked again.
	MaxAge time.Duration
	Log    io.Writer
}

// Update brings the index for one RHEL release in dir up to date, and
// returns it. An index young enough is returned as it is. A file the
// server says has not changed is not downloaded again. When the update
// fails, the index already there is returned with the error.
func Update(ctx context.Context, dir, major string, opt Options) (*Index, error) {
	if !majors.MatchString(major) {
		return nil, fmt.Errorf("Red Hat publishes no definitions for release %q", major)
	}
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: 10 * time.Minute}
	}
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	old, err := Load(dir, major)
	if err != nil {
		old = nil // unreadable: built again
	}
	if old != nil && opt.MaxAge > 0 && time.Since(old.Fetched) < opt.MaxAge {
		return old, nil
	}
	url := fmt.Sprintf("%sRHEL%s/rhel-%s-including-unpatched.oval.xml.bz2", BaseURL, major, major)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return old, err
	}
	if old != nil && old.Stamp != "" {
		req.Header.Set("If-None-Match", old.Stamp)
	}
	resp, err := opt.Client.Do(req)
	if err != nil {
		return old, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && old != nil {
		old.Fetched = time.Now().UTC()
		return old, old.save(dir)
	}
	if resp.StatusCode != http.StatusOK {
		return old, fmt.Errorf("Red Hat's definitions for RHEL %s: %s", major, resp.Status)
	}
	fmt.Fprintf(opt.Log, "reading Red Hat's definitions for RHEL %s (a large file, read once a day)\n", major)
	defs, err := Parse(bzip2.NewReader(io.LimitReader(resp.Body, maxDownload)))
	if err != nil {
		return old, fmt.Errorf("Red Hat's definitions for RHEL %s: %w", major, err)
	}
	ix := &Index{Major: major, Fetched: time.Now().UTC(), Stamp: resp.Header.Get("ETag"), Defs: defs}
	ix.build()
	return ix, ix.save(dir)
}

type criteria struct {
	Criteria  []criteria `xml:"criteria"`
	Criterion []struct {
		Comment string `xml:"comment,attr"`
	} `xml:"criterion"`
}

type definition struct {
	Class    string `xml:"class,attr"`
	ID       string `xml:"id,attr"`
	Metadata struct {
		Title      string `xml:"title"`
		References []struct {
			Source string `xml:"source,attr"`
			RefID  string `xml:"ref_id,attr"`
		} `xml:"reference"`
		Advisory struct {
			CVEs []struct {
				CVSS3  string `xml:"cvss3,attr"`
				Impact string `xml:"impact,attr"`
				ID     string `xml:",chardata"`
			} `xml:"cve"`
			Resolutions []struct {
				State      string   `xml:"state,attr"`
				Components []string `xml:"component"`
			} `xml:"affected>resolution"`
		} `xml:"advisory"`
	} `xml:"metadata"`
	Criteria criteria `xml:"criteria"`
}

var (
	installed = regexp.MustCompile(`^(\S+) is installed$`)
	absent    = regexp.MustCompile(`^(\S+) is not installed$`)
	enabled   = regexp.MustCompile(`^Module (\S+) is enabled$`)
	cveForm   = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	nameForm  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	titleTail = regexp.MustCompile(`\s*\((?:low|moderate|important|critical|none)\)\s*$`)
)

// maxDefs and maxNames bound what one file may add to the index.
const (
	maxDefs  = 200000
	maxNames = 4000
)

// Parse reads a definitions file and returns its unfixed definitions. It
// reads no further than the definitions: the tests, objects and states
// after them say how to check a system, which is not what this is for.
//
// Red Hat writes the file one element to a line, and most of it is
// patches, which are not wanted. So the lines are read first, and only
// the unfixed definitions are handed to the XML reader. A file that is
// not laid out that way is read as XML from start to finish instead.
func Parse(r io.Reader) ([]Def, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	var head bytes.Buffer
	var out []Def
	var one bytes.Buffer
	inside, skipping, lines, laidOut := false, false, 0, true
	for laidOut {
		line, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			// A line longer than any Red Hat writes: not the layout
			// this path is for.
			head.Write(line)
			laidOut = false
			break
		}
		if len(line) == 0 && err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		lines++
		if lines <= 200 {
			head.Write(line)
		}
		trimmed := bytes.TrimLeft(line, " \t")
		switch {
		case !inside && !skipping && bytes.HasPrefix(trimmed, []byte(`<definition class="vulnerability"`)):
			// Two thirds of them say what is not affected, which is not
			// wanted: those are passed over without being read as XML.
			if bytes.Contains(trimmed, []byte(".unaffected:")) {
				skipping = true
				break
			}
			inside = true
			one.Reset()
			one.Write(line)
		case skipping:
			if bytes.HasPrefix(trimmed, []byte("</definition>")) {
				skipping = false
			}
		case inside:
			one.Write(line)
			if one.Len() > maxDefinition {
				return nil, errors.New("a definition larger than Krino reads")
			}
			if bytes.HasPrefix(trimmed, []byte("</definition>")) {
				inside = false
				var d definition
				if err := xml.Unmarshal(one.Bytes(), &d); err != nil {
					return nil, err
				}
				if def, ok := d.unfixed(); ok {
					if len(out) >= maxDefs {
						return nil, errors.New("more definitions than Krino keeps")
					}
					out = append(out, def)
				}
			}
		case bytes.HasPrefix(trimmed, []byte("</definitions>")):
			return out, nil
		case lines == 200 && !bytes.Contains(head.Bytes(), []byte("<definition ")) && !bytes.Contains(head.Bytes(), []byte("<definitions>")):
			// Two hundred lines and no definitions in sight.
			laidOut = false
		}
		if err == io.EOF {
			break
		}
	}
	if laidOut && (len(out) > 0 || lines > 200) {
		return out, nil
	}
	// Not laid out one element to a line: read what was taken so far
	// again, and the rest, as XML.
	if lines > 200 || inside {
		return nil, errors.New("the definitions file is not laid out as Red Hat writes it")
	}
	return parseXML(io.MultiReader(bytes.NewReader(head.Bytes()), br))
}

// maxDefinition bounds one definition.
const maxDefinition = 16 << 20

// parseXML reads the whole file as XML.
func parseXML(r io.Reader) ([]Def, error) {
	dec := xml.NewDecoder(r)
	var out []Def
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "definitions" {
				return out, nil
			}
		case xml.StartElement:
			if t.Name.Local != "definition" {
				continue
			}
			class := ""
			for _, a := range t.Attr {
				if a.Name.Local == "class" {
					class = a.Value
				}
			}
			if class != "vulnerability" {
				// A patch: what is fixed, which Krino reads from the
				// advisories themselves.
				if err := dec.Skip(); err != nil {
					return nil, err
				}
				continue
			}
			var d definition
			if err := dec.DecodeElement(&d, &t); err != nil {
				return nil, err
			}
			if def, ok := d.unfixed(); ok {
				if len(out) >= maxDefs {
					return nil, errors.New("more definitions than Krino keeps")
				}
				out = append(out, def)
			}
		}
	}
	return out, nil
}

// unfixed turns a definition into what is kept of it.
//
// Red Hat also publishes, in the same class, what is NOT affected: a
// definition per CVE named "Unaffected components for: …", written so
// that it can never hold (each package "is installed" and "is not
// installed" at once). Those are not unfixed vulnerabilities, and are
// left out twice over: by their identifier, and by never taking a
// package whose own group also requires it to be absent.
func (d definition) unfixed() (Def, bool) {
	if strings.Contains(d.ID, ".unaffected:") || strings.HasPrefix(strings.TrimSpace(d.Metadata.Title), "Unaffected components for:") {
		return Def{}, false
	}
	out := Def{Title: titleTail.ReplaceAllString(strings.TrimSpace(d.Metadata.Title), ""), Groups: map[string][]string{}}
	for _, r := range d.Metadata.References {
		if r.Source == "CVE" && cveForm.MatchString(r.RefID) {
			out.CVE = r.RefID
			break
		}
	}
	if out.CVE == "" {
		return Def{}, false
	}
	for _, c := range d.Metadata.Advisory.CVEs {
		if strings.TrimSpace(c.ID) != out.CVE {
			continue
		}
		out.Impact = strings.ToLower(c.Impact)
		// "6.5/CVSS:3.1/AV:N/…": the score, then the vector.
		if _, vector, ok := strings.Cut(c.CVSS3, "/"); ok && strings.HasPrefix(vector, "CVSS:") {
			out.CVSS = vector
		}
	}
	for _, r := range d.Metadata.Advisory.Resolutions {
		for _, c := range r.Components {
			if c = strings.TrimSpace(c); nameForm.MatchString(c) && r.State != "" {
				if out.States == nil {
					out.States = map[string]string{}
				}
				out.States[c] = r.State
			}
		}
	}
	count := 0
	var walk func(c criteria, module string)
	walk = func(c criteria, module string) {
		for _, cr := range c.Criterion {
			if m := enabled.FindStringSubmatch(cr.Comment); m != nil {
				module = m[1]
			}
		}
		never := map[string]bool{}
		for _, cr := range c.Criterion {
			if m := absent.FindStringSubmatch(cr.Comment); m != nil {
				never[m[1]] = true
			}
		}
		for _, cr := range c.Criterion {
			if m := installed.FindStringSubmatch(cr.Comment); m != nil && nameForm.MatchString(m[1]) && !never[m[1]] && count < maxNames {
				out.Groups[module] = append(out.Groups[module], m[1])
				count++
			}
		}
		for _, sub := range c.Criteria {
			walk(sub, module)
		}
	}
	walk(d.Criteria, "")
	if count == 0 {
		return Def{}, false
	}
	for module, names := range out.Groups {
		sort.Strings(names)
		out.Groups[module] = uniq(names)
	}
	return out, true
}

func uniq(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}
