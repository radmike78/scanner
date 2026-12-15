//go:build !linux

package main

import "errors"

func labPreflight([]string) error {
	return errors.New("lab preflight requires rootless Podman on Linux")
}

func packageLab([]string) error { return errors.New("package lab requires rootless Podman on Linux") }
