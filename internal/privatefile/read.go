// Package privatefile reads bounded owner-private configuration and evidence.
package privatefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/radmike78/scanner/internal/fileguard"
)

var invalid = errors.New("private file unavailable")

func Read(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, invalid
	}
	f, err := os.Lstat(path)
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || f.Size() > limit {
		return nil, invalid
	}
	file, err := fileguard.Open(path, limit, true)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !os.SameFile(f, st) || st.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, invalid
	}
	return b, nil
}
