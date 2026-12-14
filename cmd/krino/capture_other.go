//go:build !linux

package main

import "errors"

func captureDebian([]string) error { return errors.New("capture-dpkg requires a Linux collector") }
