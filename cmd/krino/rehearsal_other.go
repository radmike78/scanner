//go:build !linux

package main

import (
	"errors"
	"io"

	"github.com/radmike78/scanner/pkg/report"
)

func rehearsal(io.Writer, []string) error { return errors.New("disposable lab requires Linux") }
func attachTrial(map[string]any, string, report.FileRecord, report.FileRecord) (bool, error) {
	return true, errors.New("lab replay requires Linux")
}
