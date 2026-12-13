package console

import (
	"os"
	"path/filepath"
	"syscall"
)

func lockState(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errConfig
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, errConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errConfig
	}
	got, err := f.Stat()
	if err != nil || !os.SameFile(info, got) || syscall.Flock(int(f.Fd()), syscall.LOCK_NB|syscall.LOCK_EX) != nil {
		f.Close()
		return nil, errStore
	}
	return f, nil
}
