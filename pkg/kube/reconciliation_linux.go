package kube

import (
	"os"
	"syscall"

	"github.com/radmike78/scanner/internal/fileguard"
)

func lockRuntimeDirectory(path string) (*os.File, error) {
	root, err := fileguard.LocalRoot(path, true)
	if err != nil {
		return nil, errReader
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return nil, errReader
	}
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = dir.Close()
		return nil, errReader
	}
	return dir, nil
}
