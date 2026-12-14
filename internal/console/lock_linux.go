package console

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/radmike78/scanner/internal/fileguard"
)

func lockState(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errConfig
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, errConfig
	}
	f, err := fileguard.Directory(path)
	if err != nil {
		return nil, errConfig
	}
	got, err := f.Stat()
	if err != nil || !os.SameFile(info, got) || syscall.Flock(int(f.Fd()), syscall.LOCK_NB|syscall.LOCK_EX) != nil {
		return nil, errors.Join(errStore, f.Close())
	}
	return f, nil
}
