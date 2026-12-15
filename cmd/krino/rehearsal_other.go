//go:build !linux

package main

import (
	"errors"
	"io"
)

func rehearsal(io.Writer, []string) error { return errors.New("disposable lab requires Linux") }
