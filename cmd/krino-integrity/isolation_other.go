//go:build !linux

package main

import (
	"errors"
	"os"
)

func isolation() error                            { return errors.New("Linux cgroup v2 required") }
func openBlob(*os.File, string) (*os.File, error) { return nil, isolation() }
