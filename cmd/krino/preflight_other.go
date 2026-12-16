//go:build !linux

package main

import (
	"errors"
	"io"
)

func labPreflight([]string) error {
	return errors.New("lab preflight requires rootless Podman on Linux")
}

func packageLab([]string) error              { return errors.New("package lab requires rootless Podman on Linux") }
func qualifyGuest(io.Writer, []string) error { return errors.New("guest qualification requires Linux") }
func reviewImage(io.Writer, []string) error  { return errors.New("image review requires Linux") }
