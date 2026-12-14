// Package fileguard protects local files in administrator-selected directories.
// It is not a sandbox for arbitrary paths from network clients.
package fileguard

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
)

var invalid = errors.New("unsafe, changed or oversized local file")

func Open(path string, limit int64, private bool) (*os.File, error) {
	if limit < 0 {
		return nil, invalid
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	valid := func(s os.FileInfo) bool {
		return s.Mode().IsRegular() && s.Size() <= limit && (!private || s.Mode().Perm()&0077 == 0)
	}
	if !valid(before) {
		return nil, invalid
	}
	// Pin the selected parent. Even a replacement leaf must stay within it.
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	f, err := parent.OpenFile(filepath.Base(path), os.O_RDONLY|readFlags, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !valid(after) || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errors.Join(invalid, f.Close())
	}
	return f, nil
}

func Read(path string, limit int64, private bool) ([]byte, error) {
	if limit == math.MaxInt64 {
		return nil, invalid
	}
	f, err := Open(path, limit, private)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	st, statErr := f.Stat()
	if err = errors.Join(err, statErr, f.Close()); err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit || int64(len(raw)) != st.Size() || private && st.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	return raw, nil
}

// Replace publishes a closed, synced, private regular file. Never truncate an
// existing destination during encoding or follow a link at that destination.
func Replace(path string, write func(io.Writer) error) (err error) {
	dir := filepath.Dir(path)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0 {
		return invalid
	}
	if old, e := os.Lstat(path); e == nil {
		if !old.Mode().IsRegular() {
			return invalid
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	tmp, err := os.CreateTemp(dir, ".krino-output-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	if err = write(tmp); err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func Store(path string, data []byte) error {
	return Replace(path, func(w io.Writer) error { _, err := w.Write(data); return err })
}

// Directory opens a state or sync directory without accepting a replacement,
// symlink or special file in its place.
func Directory(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() {
		return nil, invalid
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	got, err := f.Stat()
	if err != nil || !got.IsDir() || !os.SameFile(st, got) {
		return nil, errors.Join(invalid, f.Close())
	}
	return f, nil
}
