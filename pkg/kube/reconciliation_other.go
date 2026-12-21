//go:build !linux

package kube

import "os"

func lockRuntimeDirectory(string) (*os.File, error) { return nil, errReader }
