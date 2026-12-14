// Package updateinfo reads the security advisories rpm distributions
// publish inside their package repositories (repodata/updateinfo.xml):
// Amazon Linux's ALAS and Fedora's update notices.
// Each advisory names the CVEs it fixes and the exact package builds that
// fix them, which is what dnf and yum use for "dnf updateinfo".
package updateinfo

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Advisory is one update notice.
type Advisory struct {
	ID       string
	Type     string // security, bugfix, enhancement, newpackage
	Severity string
	Title    string
	Issued   string
	CVEs     []string
	Packages []Package
}

// Package is one fixed build an advisory ships.
type Package struct {
	Name, Epoch, Version, Release, Arch string
}

// EVR is the build's [epoch:]version-release.
func (p Package) EVR() string {
	vr := p.Version + "-" + p.Release
	if p.Epoch != "" && p.Epoch != "0" {
		return p.Epoch + ":" + vr
	}
	return vr
}

var cveRE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// Parse reads updateinfo XML, streaming one update at a time.
func Parse(r io.Reader) ([]Advisory, error) {
	dec := xml.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	var out []Advisory
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "update" {
			continue
		}
		var u struct {
			Type        string `xml:"type,attr"`
			ID          string `xml:"id"`
			Title       string `xml:"title"`
			Severity    string `xml:"severity"`
			Description string `xml:"description"`
			Issued      struct {
				Date string `xml:"date,attr"`
			} `xml:"issued"`
			References []struct {
				ID    string `xml:"id,attr"`
				Type  string `xml:"type,attr"`
				Title string `xml:"title,attr"`
				Href  string `xml:"href,attr"`
			} `xml:"references>reference"`
			Packages []struct {
				Name    string `xml:"name,attr"`
				Epoch   string `xml:"epoch,attr"`
				Version string `xml:"version,attr"`
				Release string `xml:"release,attr"`
				Arch    string `xml:"arch,attr"`
			} `xml:"pkglist>collection>package"`
		}
		if err := dec.DecodeElement(&u, &se); err != nil {
			return out, err
		}
		a := Advisory{ID: strings.TrimSpace(u.ID), Type: u.Type, Severity: strings.TrimSpace(u.Severity), Title: strings.TrimSpace(u.Title), Issued: u.Issued.Date}
		seen := map[string]bool{}
		for _, ref := range u.References {
			// Amazon and Oracle give CVE references; Fedora gives bugzilla
			// references whose titles name the CVEs ("CVE-2024-1234 curl: ...").
			for _, c := range cveRE.FindAllString(ref.ID+" "+ref.Title+" "+ref.Href, -1) {
				if !seen[c] {
					seen[c] = true
					a.CVEs = append(a.CVEs, c)
				}
			}
		}
		if u.Type == "security" {
			// Fedora often names the fixed CVEs only in the text of a
			// security update. Only security updates are read this way, so a
			// bug-fix note mentioning a CVE is not taken as its fix.
			for _, c := range cveRE.FindAllString(u.Description, -1) {
				if !seen[c] {
					seen[c] = true
					a.CVEs = append(a.CVEs, c)
				}
			}
		}
		pk := map[string]bool{}
		for _, p := range u.Packages {
			if p.Arch == "src" || p.Name == "" || p.Version == "" {
				continue
			}
			key := p.Name + "|" + p.Epoch + "|" + p.Version + "|" + p.Release
			if pk[key] {
				continue // the same build for another architecture
			}
			pk[key] = true
			a.Packages = append(a.Packages, Package{p.Name, p.Epoch, p.Version, p.Release, p.Arch})
		}
		out = append(out, a)
	}
}

// Repo is one repository's base URL, or a mirror list that names one.
type Repo struct {
	Base       string // ends with /
	MirrorList string // a URL whose first http(s) line is the base
	// Fallback is tried when Base answers 404: Fedora moves a release's
	// repositories to its archive when the release ends.
	Fallback string
}

// Repos returns the repositories whose advisories cover a release, by
// os-release ID and VERSION_ID. arch is an rpm architecture.
func Repos(distro, version, arch string) []Repo {
	major, _, _ := strings.Cut(version, ".")
	switch distro {
	case "amzn":
		switch major {
		case "2023":
			return []Repo{{MirrorList: "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/" + arch + "/mirror.list"}}
		case "2":
			return []Repo{{MirrorList: "https://cdn.amazonlinux.com/2/core/latest/" + arch + "/mirror.list"}}
		}
	}
	return nil
}

// Fetch downloads and parses a repository's updateinfo. The file's
// checksum is verified against the repository index (repomd.xml) before
// it is read.
func Fetch(ctx context.Context, client *http.Client, repo Repo) ([]Advisory, error) {
	if client == nil {
		client = http.DefaultClient
	}
	base := repo.Base
	if repo.MirrorList != "" {
		raw, err := get(ctx, client, repo.MirrorList, 64<<10)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "https://") {
				base = strings.TrimSuffix(line, "/") + "/"
				break
			}
		}
		if base == "" {
			return nil, fmt.Errorf("%s names no https mirror", repo.MirrorList)
		}
	}
	md, err := get(ctx, client, base+"repodata/repomd.xml", 1<<20)
	var nf notFound
	if errors.As(err, &nf) && repo.Fallback != "" {
		base = repo.Fallback
		md, err = get(ctx, client, base+"repodata/repomd.xml", 1<<20)
	}
	if err != nil {
		return nil, err
	}
	var idx struct {
		Data []struct {
			Type     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
			Checksum struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"checksum"`
		} `xml:"data"`
	}
	if err := xml.Unmarshal(md, &idx); err != nil {
		return nil, fmt.Errorf("%srepodata/repomd.xml: %w", base, err)
	}
	for _, d := range idx.Data {
		if d.Type != "updateinfo" {
			continue
		}
		href := d.Location.Href
		if strings.Contains(href, "..") || strings.HasPrefix(href, "/") || strings.Contains(href, "://") {
			return nil, fmt.Errorf("repomd names an unexpected location %q", href)
		}
		body, err := getStream(ctx, client, base+href)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		var h hash.Hash
		switch strings.ToLower(d.Checksum.Type) {
		case "sha256":
			h = sha256.New()
		case "sha512":
			h = sha512.New()
		default:
			return nil, fmt.Errorf("%s: unsupported checksum %q", href, d.Checksum.Type)
		}
		raw, err := io.ReadAll(io.TeeReader(io.LimitReader(body, 512<<20), h))
		if err != nil {
			return nil, err
		}
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, strings.TrimSpace(d.Checksum.Value)) {
			return nil, fmt.Errorf("%s: checksum mismatch (repomd says %s, got %s)", href, strings.TrimSpace(d.Checksum.Value), got)
		}
		r, err := decompress(href, raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", href, err)
		}
		return Parse(r)
	}
	return nil, fmt.Errorf("%s publishes no updateinfo", base)
}

func decompress(name string, raw []byte) (io.Reader, error) {
	br := strings.NewReader(string(raw))
	switch {
	case strings.HasSuffix(name, ".gz"):
		return gzip.NewReader(br)
	case strings.HasSuffix(name, ".zst"):
		d, err := zstd.NewReader(br, zstd.WithDecoderMaxMemory(1<<30))
		if err != nil {
			return nil, err
		}
		return d.IOReadCloser(), nil
	case strings.HasSuffix(name, ".bz2"):
		return bzip2.NewReader(br), nil
	case strings.HasSuffix(name, ".xml"):
		return br, nil
	}
	return nil, fmt.Errorf("unknown compression")
}

type notFound struct{ url string }

func (e notFound) Error() string { return e.url + ": 404 Not Found" }

func getStream(ctx context.Context, client *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.Join(notFound{url}, resp.Body.Close())
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.Join(fmt.Errorf("%s: %s", url, resp.Status), resp.Body.Close())
	}
	return resp.Body, nil
}

func get(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	body, err := getStream(ctx, client, url)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return io.ReadAll(io.LimitReader(body, limit))
}
