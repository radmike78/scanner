package match

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// An advisory archive holds every advisory an ecosystem has ever had, and
// an image has a few dozen packages. Reading all of the archive to match
// those few was most of the time a scan took.
//
// So the archive is read whole once, when it is new, to write down which
// of its records speak about which package. After that a scan reads that
// list, and only the records for the packages it meets.
//
// The list is tied to the archive by the archive's SHA-256, worked out
// from the archive's bytes on every load. A list for another archive, or
// one that is damaged, is not used: it is made again. Whoever could change
// the list could change the archive beside it, so it adds nobody to trust.

// indexFormat changes when what the list holds changes, so that a list
// written by an older Krino is made again.
const indexFormat = 1

// archiveIndex is the list for one archive.
type archiveIndex struct {
	Format  int    `json:"format"`
	Archive string `json:"archive_sha256"`
	// Count is how many records the archive holds, and Content the digest
	// of all of them: the same two things a full read used to report.
	Count   int    `json:"count"`
	Content string `json:"content"`
	// Names are the records' names in the archive, in the archive's order,
	// and Keys the places in Names of the records that speak about each
	// package.
	Names []string           `json:"names"`
	Keys  map[string][]int32 `json:"keys"`
}

func indexPath(dir string, eco Ecosystem) string {
	return filepath.Join(dir, strings.ReplaceAll(string(eco), " ", "-")+".index.json.gz")
}

// lazyArchive is an archive whose records are read as they are needed.
type lazyArchive struct {
	eco     Ecosystem
	feed    string
	path    string
	digest  string
	idx     *archiveIndex
	wanted  func(ecosystem string) bool
	covered map[string]bool
	// read marks the records already filed, and done the packages all of
	// whose records are.
	read []bool
	done map[string]bool
	ids  map[string]bool
}

// attach makes an archive ready to be read from, and returns the digest of
// its advisories. It returns an error that satisfies os.IsNotExist when
// the archive is not there.
func (db *DB) attach(dir string, eco Ecosystem, wanted func(string) bool, covered map[string]bool) (string, error) {
	return db.attachFile(archivePath(dir, eco), indexPath(dir, eco), eco, "", wanted, covered)
}

// attachFile is attach for an archive at a path of its own. feed, when
// given, is recorded on each advisory as where it was read from.
func (db *DB) attachFile(path, listPath string, eco Ecosystem, feed string, wanted func(string) bool, covered map[string]bool) (string, error) {
	digest, err := digestOf(path)
	if err != nil {
		return "", err
	}
	idx, ok := readIndex(listPath, digest)
	if !ok {
		if idx, err = buildIndex(path, digest); err != nil {
			return "", err
		}
		// Not being able to keep the list costs time on the next scan
		// and nothing else, so a directory that cannot be written to is
		// not an error.
		_ = writeIndex(listPath, idx)
	}
	db.lazy = append(db.lazy, &lazyArchive{eco: eco, feed: feed, path: path, digest: digest, idx: idx, wanted: wanted, covered: covered,
		read: make([]bool, len(idx.Names)), done: map[string]bool{}, ids: map[string]bool{}})
	db.Count += idx.Count
	return idx.Content, nil
}

// lookup returns the advisories filed under a package, reading them from
// the archives first if they have not been read yet.
func (db *DB) lookup(key string) []Entry {
	db.ensure([]string{key})
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.byPackage[key]
}

// ensure reads, from each archive, the records for the packages named
// that have not been read yet. Asking for many at once opens each archive
// once, which is what Match does for an image's packages.
func (db *DB) ensure(keys []string) {
	db.mu.Lock()
	defer db.mu.Unlock()
	for _, a := range db.lazy {
		var fresh []string
		for _, k := range keys {
			if !a.done[k] {
				fresh = append(fresh, k)
				a.done[k] = true
			}
		}
		if len(fresh) == 0 {
			continue
		}
		if err := db.read(a, fresh); err != nil && db.loadErr == nil {
			// Match has no way to fail, so the first failure is kept
			// and reported by Err. Nothing is filed from a record that
			// could not be read.
			db.loadErr = fmt.Errorf("%s: %w", a.eco, err)
		}
	}
}

// Err reports whether any advisory that was needed could not be read. A
// scan that ignores it may be missing findings.
func (db *DB) Err() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.loadErr
}

// read files the records of one archive that speak about the packages
// named.
func (db *DB) read(a *lazyArchive, keys []string) error {
	var todo []int32
	for _, key := range keys {
		for _, n := range a.idx.Keys[key] {
			if n < 0 || int(n) >= len(a.read) {
				return errors.New("the list of records does not fit the archive")
			}
			if !a.read[n] && !slices.Contains(todo, n) {
				todo = append(todo, n)
			}
		}
	}
	if len(todo) == 0 {
		return nil
	}
	// In the archive's order, so the same packages always give the same
	// advisories in the same order.
	slices.Sort(todo)
	file, err := openFeed(a.path)
	if err != nil {
		return err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(file, st.Size())
	if err != nil {
		return err
	}
	if len(zr.File) != len(a.idx.Names) {
		return errors.New("the archive changed while it was being read")
	}
	for _, n := range todo {
		f := zr.File[n]
		if f.Name != a.idx.Names[n] {
			return errors.New("the archive changed while it was being read")
		}
		e, _, _, err := readAdvisory(f, maxAdvisoryBytes, nil)
		if err != nil {
			return err
		}
		if a.ids[e.ID] {
			return errors.New("duplicate advisory ID")
		}
		a.ids[e.ID] = true
		a.read[n] = true
		db.file(a, e)
	}
	return nil
}

// file puts one advisory under each package it speaks about.
func (db *DB) file(a *lazyArchive, e Entry) {
	// A record its publisher has withdrawn says nothing any more. The
	// archives keep such records, marked, so that those who saw them can
	// tell they were taken back.
	if strings.TrimSpace(e.Withdrawn) != "" {
		return
	}
	if a.feed != "" {
		e.feed = a.feed
	}
	// Each package keeps the advisory with only its own part of it. A
	// kernel advisory names hundreds of packages; keeping the whole of it
	// under every one of them is what made a distribution's archive too
	// large to hold.
	byKey := map[string][]int{}
	var order []string
	for i := range e.Affected {
		aff := &e.Affected[i]
		if !a.wanted(aff.Package.Ecosystem) {
			continue
		}
		if _, rel, _ := strings.Cut(aff.Package.Ecosystem, ":"); a.covered[rel] {
			continue
		}
		if a.eco == EcoUbuntu {
			// Ubuntu repeats its list of built packages inside every
			// entry. Nothing here reads it.
			aff.EcosystemSpecific, aff.DatabaseSpecific = nil, nil
			// Its ranges say everything its list of every version ever
			// published does, in far less room.
			if len(aff.Ranges) > 0 {
				aff.Versions = nil
			}
		}
		key := indexKey(aff.Package.Ecosystem, aff.Package.Name)
		if _, seen := byKey[key]; !seen {
			order = append(order, key)
		}
		byKey[key] = append(byKey[key], i)
	}
	if len(order) == 0 {
		return
	}
	all := e.Affected
	for _, key := range order {
		part := e
		part.Affected = all[:0:0]
		for _, i := range byKey[key] {
			part.Affected = append(part.Affected, all[i])
		}
		db.byPackage[key] = append(db.byPackage[key], part)
	}
	db.noteBundle(e)
}

// buildIndex reads every record of an archive once. It checks each one as
// a full read always did, and notes which packages it speaks about.
func buildIndex(path, digest string) (*archiveIndex, error) {
	file, err := openFeed(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(file, st.Size())
	if err != nil {
		return nil, err
	}
	if len(zr.File) > maxRecords {
		return nil, errors.New("too many feed entries")
	}
	idx := &archiveIndex{Format: indexFormat, Archive: digest, Keys: map[string][]int32{}, Names: make([]string, len(zr.File))}
	type read struct {
		id     string
		keys   []string
		digest [32]byte
		err    error
		skip   bool
	}
	// Records are read a batch at a time on several cores and noted in
	// the archive's order, so the list does not depend on how many cores
	// there were. The size budget is charged before a batch is read.
	const batch = 256
	workers := min(runtime.NumCPU(), 8)
	remaining := uint64(maxExpandedBytes)
	ids := map[string]bool{}
	var stamps [][32]byte
	for start := 0; start < len(zr.File); start += batch {
		chunk := zr.File[start:min(start+batch, len(zr.File))]
		for _, f := range chunk {
			if !strings.HasSuffix(f.Name, ".json") {
				continue
			}
			if f.UncompressedSize64 > remaining {
				return nil, errors.New("invalid or oversized advisory")
			}
			remaining -= f.UncompressedSize64
		}
		out := make([]read, len(chunk))
		var wg sync.WaitGroup
		next := make(chan int)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					r := &out[i]
					if !strings.HasSuffix(chunk[i].Name, ".json") {
						r.skip = true
						continue
					}
					r.id, r.keys, r.digest, r.err = noteAdvisory(chunk[i])
				}
			}()
		}
		for i := range chunk {
			next <- i
		}
		close(next)
		wg.Wait()
		for i, r := range out {
			idx.Names[start+i] = chunk[i].Name
			if r.skip {
				continue
			}
			if r.err != nil {
				return nil, r.err
			}
			if ids[r.id] {
				return nil, errors.New("duplicate advisory ID")
			}
			ids[r.id] = true
			stamps = append(stamps, r.digest)
			for _, k := range r.keys {
				idx.Keys[k] = append(idx.Keys[k], int32(start+i))
			}
		}
	}
	if len(stamps) == 0 {
		return nil, errors.New("archive contains no advisories")
	}
	idx.Count = len(stamps)
	// Sorted, because the order of an archive is not a property of the
	// advisories in it.
	slices.SortFunc(stamps, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	for _, st := range stamps {
		h.Write(st[:])
	}
	idx.Content = fmt.Sprintf("sha256:%x", h.Sum(nil))
	return idx, nil
}

// noteAdvisory reads one record for the list: its id, the packages it
// speaks about, and its digest.
func noteAdvisory(f *zip.File) (string, []string, [32]byte, error) {
	var zero [32]byte
	if !f.Mode().IsRegular() || f.UncompressedSize64 > maxAdvisoryBytes {
		return "", nil, zero, errors.New("invalid or oversized advisory")
	}
	r, err := f.Open()
	if err != nil {
		return "", nil, zero, err
	}
	b, err := io.ReadAll(io.LimitReader(r, maxAdvisoryBytes+1))
	if err = errors.Join(err, r.Close()); err != nil {
		return "", nil, zero, err
	}
	if uint64(len(b)) != f.UncompressedSize64 || !utf8.Valid(b) {
		return "", nil, zero, errors.New("invalid advisory record")
	}
	var rec struct {
		ID       string `json:"id"`
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
		} `json:"affected"`
	}
	if json.Unmarshal(b, &rec) != nil || rec.ID == "" {
		return "", nil, zero, errors.New("invalid advisory record")
	}
	var keys []string
	for _, a := range rec.Affected {
		if k := indexKey(a.Package.Ecosystem, a.Package.Name); !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return rec.ID, keys, sha256.Sum256(b), nil
}

// readIndex returns the kept list for an archive, when there is one and it
// is for the archive with this digest.
func readIndex(path, digest string) (*archiveIndex, bool) {
	f, err := openFeed(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	zr, err := gzip.NewReader(io.LimitReader(f, maxArchiveBytes))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	var idx archiveIndex
	dec := json.NewDecoder(io.LimitReader(zr, 1<<30))
	if dec.Decode(&idx) != nil || idx.Format != indexFormat || idx.Archive != digest || idx.Count <= 0 || idx.Keys == nil || len(idx.Names) == 0 || len(idx.Names) > maxRecords {
		return nil, false
	}
	return &idx, true
}

func writeIndex(path string, idx *archiveIndex) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".index-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	if err := json.NewEncoder(zw).Encode(idx); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := zw.Close(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
