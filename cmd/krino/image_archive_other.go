//go:build !linux

package main

import (
	"errors"
	"io"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func (imageArchive) read(_, _, _, _ io.Reader, _ string, _ time.Time) (*report.Portfolio, error) {
	return nil, errors.New("local encrypted evidence archives require Linux")
}
