//go:build !linux

package main

import "errors"

func rebaseOCI([]string) error { return errors.New("rebase-oci requires a Linux worker") }
