//go:build !linux

package main

import "os"

func openResults(path string) (*os.File, error) {
	return os.Open(path)
}
