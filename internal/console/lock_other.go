//go:build !linux

package console

import (
	"errors"
	"os"
)

func lockState(string) (*os.File, error) { return nil, errors.New("console service requires Linux") }
