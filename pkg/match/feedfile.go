package match

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/radmike78/scanner/internal/fileguard"
)

// Keep downloaded and expanded content bounded even when the cache is
// supplied offline. Identifying bytes does not authenticate a publisher.
const (
	maxArchiveBytes  int64 = 1 << 30
	maxExpandedBytes int64 = 2 << 30
	maxAdvisoryBytes       = 16 << 20
	maxRecords             = 500000
)

var ecosystemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _+.-]{0,79}(:[0-9]{1,8})?$`)

func cachedArchive(path string, age time.Duration) (os.FileInfo, bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxArchiveBytes {
		return nil, false
	}
	elapsed := time.Since(st.ModTime())
	return st, elapsed >= 0 && elapsed < age
}

func openFeed(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxArchiveBytes || st.ModTime().After(time.Now()) {
		return nil, errors.New("invalid feed file")
	}
	f, err := fileguard.Open(path, maxArchiveBytes, false)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(st, current) || st.Size() != current.Size() || !st.ModTime().Equal(current.ModTime()) {
		return nil, errors.Join(errors.New("feed changed during open"), f.Close())
	}
	return f, nil
}

// Do not trust size, mtime or digest sidecars as evidence of content.
func digestOf(path string) (string, error) {
	f, err := openFeed(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if err := copyBounded(h, f, maxArchiveBytes); err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}

func copyBounded(dst io.Writer, src io.Reader, limit int64) error {
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return errors.New("feed exceeds byte limit")
	}
	return nil
}

// Read to EOF so the ZIP checksum is checked even when the JSON decoder
// would accept an initial object. A bad record invalidates the whole load.
func readAdvisory(f *zip.File, remaining uint64) (Entry, [32]byte, error) {
	var e Entry
	var zero [32]byte
	if !f.Mode().IsRegular() || f.UncompressedSize64 > maxAdvisoryBytes || f.UncompressedSize64 > remaining {
		return e, zero, errors.New("invalid or oversized advisory")
	}
	r, err := f.Open()
	if err != nil {
		return e, zero, err
	}
	b, err := io.ReadAll(io.LimitReader(r, maxAdvisoryBytes+1))
	if err = errors.Join(err, r.Close()); err != nil {
		return e, zero, err
	}
	if uint64(len(b)) != f.UncompressedSize64 || !utf8.Valid(b) || json.Unmarshal(b, &e) != nil || e.ID == "" {
		return e, zero, errors.New("invalid advisory record")
	}
	return e, sha256.Sum256(b), nil
}
