package fileguard

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// LocalRoot pins an administrator-selected directory. When private is set
// only the current account may have access. Parent paths must be trusted.
func LocalRoot(path string, private bool) (*os.Root, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() {
		return nil, invalid
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, invalid
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) || private && !owned(after, 0700) {
		return nil, errors.Join(invalid, root.Close())
	}
	return root, nil
}

// Child accepts a single level only. Traverse nested directories one
// component at a time without following symlinks at any boundary.
func Child(root *os.Root, name string) (*os.Root, error) {
	if !fs.ValidPath(name) || name == "." || strings.Contains(name, "/") {
		return nil, invalid
	}
	before, err := root.Lstat(name)
	if err != nil || !before.IsDir() {
		return nil, invalid
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, invalid
	}
	after, err := child.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.Join(invalid, child.Close())
	}
	return child, nil
}

func owned(info os.FileInfo, mode os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid()) && info.Mode().Perm() == mode &&
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 && (info.IsDir() || st.Nlink == 1)
}

// LocalFile opens a nonempty direct child. A private object must also
// have a single link and owner-only read or read/write permissions.
func LocalFile(root *os.Root, name string, limit int64, private bool) (*os.File, int64, error) {
	if !fs.ValidPath(name) || name == "." || strings.Contains(name, "/") {
		return nil, 0, invalid
	}
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > limit {
		return nil, 0, invalid
	}
	f, err := root.OpenFile(name, os.O_RDONLY|readFlags, 0)
	if err != nil {
		return nil, 0, invalid
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || private && !(owned(after, 0400) || owned(after, 0600)) {
		return nil, 0, errors.Join(invalid, f.Close())
	}
	return f, after.Size(), nil
}
