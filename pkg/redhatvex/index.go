package redhatvex

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/radmike78/scanner/internal/fileguard"
)

// BaseURL is where Red Hat publishes VEX: one document per CVE, a dated
// archive of all of them, and lists of changes and deletions since.
const BaseURL = "https://security.access.redhat.com/data/csaf/v2/vex/"

// FileName is the index's name in the advisory directory.
const FileName = "redhat-vex.json.gz"

// Index holds the unfixed rpm entries of every Red Hat VEX document.
//
// Two forms exist. Update works on CVEs, the per-CVE records, because
// changes arrive per CVE. Matching only needs lookups by package name, and
// the records of tens of thousands of CVEs with millions of (product,
// package) pairs would cost most of a gigabyte as Go strings and structs;
// Load therefore streams the file into compact tables instead.
type Index struct {
	Version int `json:"version"`
	// Archive is the dated archive the index was built from.
	Archive string `json:"archive"`
	// Through is the newest change applied: documents changed after it are
	// fetched on the next update.
	Through time.Time         `json:"through"`
	CVEs    map[string]Record `json:"cves"`

	c *compact
}

// Ref is one row with its CVE.
type Ref struct {
	CVE   string
	Title string
	Row
}

const indexVersion = 2

// compact is the matching form: strings interned once, one small struct
// per group, and per package name a list of the groups naming it.
type compact struct {
	strs   []string
	intern map[string]int
	cves   []int // CVE string index, per CVE number
	titles []int
	groups []cgroup
	byName map[string][]posting
}

type cgroup struct {
	cve                           int
	product, impact, cvss, module int
	state                         int
}

type posting struct {
	group  int
	source bool
}

func newCompact() *compact {
	return &compact{intern: map[string]int{"": 0}, strs: []string{""}, byName: map[string][]posting{}}
}

func (c *compact) id(s string) int {
	if i, ok := c.intern[s]; ok {
		return i
	}
	i := len(c.strs)
	c.strs = append(c.strs, s)
	c.intern[s] = i
	return i
}

func (c *compact) add(cve string, rec Record) {
	n := len(c.cves)
	c.cves = append(c.cves, c.id(cve))
	c.titles = append(c.titles, c.id(rec.Title))
	for _, g := range rec.Groups {
		gi := len(c.groups)
		c.groups = append(c.groups, cgroup{cve: n, product: c.id(g.Product), impact: c.id(g.Impact), cvss: c.id(g.CVSS), module: c.id(g.Module), state: c.id(string(g.State))})
		for _, name := range g.Packages {
			name = c.strs[c.id(name)]
			c.byName[name] = append(c.byName[name], posting{gi, false})
		}
		for _, name := range g.Sources {
			name = c.strs[c.id(name)]
			c.byName[name] = append(c.byName[name], posting{gi, true})
		}
	}
}

// Lookup returns the rows for an rpm name, as Red Hat lists it.
func (ix *Index) Lookup(name string) []Ref {
	if ix == nil {
		return nil
	}
	if ix.c == nil {
		ix.c = newCompact()
		for cve, rec := range ix.CVEs {
			ix.c.add(cve, rec)
		}
	}
	c := ix.c
	var out []Ref
	for _, p := range c.byName[name] {
		g := c.groups[p.group]
		out = append(out, Ref{CVE: c.strs[c.cves[g.cve]], Title: c.strs[c.titles[g.cve]], Row: Row{
			Product: c.strs[g.product], Package: name, Source: p.source, Module: c.strs[g.module],
			State: State(c.strs[g.state]), Impact: c.strs[g.impact], CVSS: c.strs[g.cvss],
		}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out
}

// Len is the number of CVEs in the index.
func (ix *Index) Len() int {
	if ix == nil {
		return 0
	}
	if ix.c != nil {
		return len(ix.c.cves)
	}
	return len(ix.CVEs)
}

// Load reads an index for matching. A missing file returns nil and no
// error; so does one in an older layout, which the next update rebuilds.
func Load(dir string) (*Index, error) { return load(dir, false) }

// loadFull reads an index with its per-CVE records, for updating.
func loadFull(dir string) (*Index, error) { return load(dir, true) }

func load(dir string, full bool) (*Index, error) {
	f, err := fileguard.Open(filepath.Join(dir, FileName), 1<<30, false)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	// Streamed key by key, and the CVE map record by record, so only one
	// CVE's record is ever held as Go structures.
	defer zr.Close()
	limited := &io.LimitedReader{R: zr, N: 2<<30 + 1}
	dec := json.NewDecoder(bufio.NewReaderSize(limited, 1<<20))
	bad := func(err error) (*Index, error) { return nil, fmt.Errorf("%s: %w", FileName, err) }
	if _, err := dec.Token(); err != nil {
		return bad(err)
	}
	ix := &Index{}
	if full {
		ix.CVEs = map[string]Record{}
	} else {
		ix.c = newCompact()
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		switch t {
		case "version":
			err = dec.Decode(&ix.Version)
			if err == nil && ix.Version != indexVersion {
				return nil, nil
			}
		case "archive":
			err = dec.Decode(&ix.Archive)
		case "through":
			err = dec.Decode(&ix.Through)
		case "cves":
			if _, err = dec.Token(); err != nil {
				return bad(err)
			}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return bad(err)
				}
				cve, _ := kt.(string)
				var rec Record
				if err := dec.Decode(&rec); err != nil {
					return bad(err)
				}
				if full {
					ix.CVEs[cve] = rec
				} else {
					ix.c.add(cve, rec)
				}
			}
			_, err = dec.Token()
		default:
			var skip json.RawMessage
			err = dec.Decode(&skip)
		}
		if err != nil {
			return bad(err)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || dec.Decode(new(any)) != io.EOF || limited.N <= 0 {
		return bad(errors.New("incomplete or oversized index"))
	}
	if ix.Version != indexVersion {
		return nil, nil
	}
	if ix.c != nil {
		ix.c.intern = nil // only needed while loading
	}
	return ix, nil
}

func (ix *Index) save(dir string) error {
	tmp, err := os.CreateTemp(dir, ".vex-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	if err := json.NewEncoder(zw).Encode(ix); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := zw.Close(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, FileName))
}

func (ix *Index) set(cve string, rec Record) {
	if len(rec.Groups) == 0 {
		delete(ix.CVEs, cve)
	} else {
		ix.CVEs[cve] = rec
	}
	ix.c = nil
}

// Options control an update.
type Options struct {
	Base   string // BaseURL unless set (tests)
	Client *http.Client
	// MaxAge: an index younger than this is not refreshed.
	MaxAge time.Duration
	// MaxIncremental is how many changed documents are fetched one by one
	// before rebuilding from the archive is cheaper (default 4000).
	MaxIncremental int
	Log            io.Writer
}

// Result describes what an update did.
type Result struct {
	Refreshed bool
	Rebuilt   bool
	Changed   int
	Through   time.Time
}

// Update brings the index in dir up to date: a first build streams the
// dated archive (hundreds of megabytes, once), later updates fetch only
// the documents changed since. A failed update leaves the existing index
// in place.
func Update(ctx context.Context, dir string, opt Options) (Result, error) {
	if opt.Base == "" {
		opt.Base = BaseURL
	}
	if opt.Client == nil {
		opt.Client = http.DefaultClient
	}
	if opt.MaxIncremental == 0 {
		opt.MaxIncremental = 4000
	}
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Result{}, err
	}
	ix, err := loadFull(dir)
	if err != nil {
		ix = nil // unreadable: rebuild
	}
	if ix != nil && opt.MaxAge > 0 {
		if fi, err := os.Stat(filepath.Join(dir, FileName)); err == nil && time.Since(fi.ModTime()) < opt.MaxAge {
			return Result{Through: ix.Through}, nil
		}
	}

	changes, err := listChanges(ctx, opt, "changes.csv")
	if err != nil {
		return Result{}, err
	}
	res := Result{Refreshed: true}
	if ix == nil || countAfter(changes, ix.Through) > opt.MaxIncremental {
		if ix, err = build(ctx, opt); err != nil {
			return Result{}, err
		}
		// Saved at once: the archive is the expensive part, and a failure
		// fetching the day's changes should not cost downloading it again.
		if err := ix.save(dir); err != nil {
			return Result{}, err
		}
		res.Rebuilt = true
	}
	var todo []change
	for _, c := range changes {
		if c.at.After(ix.Through) {
			todo = append(todo, c)
		}
	}
	if err := fetchChanges(ctx, opt, ix, todo); err != nil {
		return Result{}, err
	}
	res.Changed = len(todo)
	deletions, err := listChanges(ctx, opt, "deletions.csv")
	if err != nil {
		return Result{}, err
	}
	for _, d := range deletions {
		if d.at.After(ix.Through) {
			ix.set(cveOf(d.path), Record{})
		}
	}
	for _, c := range append(todo, deletions...) {
		if c.at.After(ix.Through) {
			ix.Through = c.at
		}
	}
	if err := ix.save(dir); err != nil {
		return Result{}, err
	}
	res.Through = ix.Through
	return res, nil
}

type change struct {
	path string
	at   time.Time
}

func countAfter(cs []change, t time.Time) int {
	n := 0
	for _, c := range cs {
		if c.at.After(t) {
			n++
		}
	}
	return n
}

func get(ctx context.Context, opt Options, name string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opt.Base+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := opt.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.Join(fmt.Errorf("%s: %s", opt.Base+name, resp.Status), resp.Body.Close())
	}
	return resp.Body, nil
}

// listChanges reads changes.csv or deletions.csv: "path","timestamp".
func listChanges(ctx context.Context, opt Options, name string) ([]change, error) {
	body, err := get(ctx, opt, name)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	r := csv.NewReader(body)
	r.FieldsPerRecord = -1
	var out []change
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(rec) < 2 || !strings.HasSuffix(rec[0], ".json") {
			continue
		}
		at, err := time.Parse(time.RFC3339, rec[1])
		if err != nil {
			continue
		}
		out = append(out, change{path: rec[0], at: at})
	}
	return out, nil
}

// build streams the latest dated archive into a new index. The archive is
// never written to disk: each document is parsed as it is decompressed.
func build(ctx context.Context, opt Options) (*Index, error) {
	nameBody, err := get(ctx, opt, "archive_latest.txt")
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(nameBody, 1024))
	err = errors.Join(err, nameBody.Close())
	if err != nil {
		return nil, err
	}
	archive := strings.TrimSpace(string(raw))
	if archive == "" || strings.ContainsAny(archive, "/\\") {
		return nil, fmt.Errorf("unexpected archive name %q", archive)
	}
	// csaf_vex_2026-12-06.tar.zst holds documents as of that day; changes
	// from the start of that day on are applied after it.
	through, err := time.Parse("2006-01-02", strings.TrimSuffix(strings.TrimPrefix(archive, "csaf_vex_"), ".tar.zst"))
	if err != nil {
		return nil, fmt.Errorf("archive %q: no date in its name", archive)
	}
	fmt.Fprintf(opt.Log, "building the Red Hat VEX index from %s (a one-time download of several hundred megabytes)\n", archive)
	body, err := get(ctx, opt, archive)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	zr, err := zstd.NewReader(body, zstd.WithDecoderMaxMemory(1<<30))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	ix := &Index{Version: indexVersion, Archive: archive, Through: through.Add(-time.Nanosecond), CVEs: map[string]Record{}}
	tr := tar.NewReader(zr)
	docs, bad := 0, 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", archive, err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".json") {
			continue
		}
		cve, rec, err := Parse(tr)
		if err != nil {
			bad++
			continue
		}
		docs++
		if cve == "" {
			cve = cveOf(h.Name)
		}
		ix.set(cve, rec)
	}
	if docs == 0 {
		return nil, fmt.Errorf("%s: no documents could be read (%d failed)", archive, bad)
	}
	fmt.Fprintf(opt.Log, "Red Hat VEX: %d documents read, %d CVEs with unfixed rpm packages\n", docs, len(ix.CVEs))
	return ix, nil
}

// fetchChanges fetches changed documents a few at a time.
func fetchChanges(ctx context.Context, opt Options, ix *Index, todo []change) error {
	type result struct {
		cve string
		rec Record
		err error
	}
	jobs := make(chan change)
	results := make(chan result)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				body, err := get(ctx, opt, c.path)
				if err != nil {
					results <- result{err: err}
					continue
				}
				cve, rec, err := Parse(body)
				err = errors.Join(err, body.Close())
				if cve == "" {
					cve = cveOf(c.path)
				}
				results <- result{cve: cve, rec: rec, err: err}
			}
		}()
	}
	go func() {
		for _, c := range todo {
			select {
			case jobs <- c:
			case <-ctx.Done():
			}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	var errs []error
	for r := range results {
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		ix.set(r.cve, r.rec)
	}
	if len(errs) > 0 {
		// Through is not advanced past documents that could not be read,
		// because it only moves on success: report and retry next time.
		return fmt.Errorf("%d of %d changed VEX documents could not be fetched; first: %w", len(errs), len(todo), errs[0])
	}
	return ctx.Err()
}

func cveOf(p string) string {
	return strings.ToUpper(strings.TrimSuffix(path.Base(p), ".json"))
}
