//go:build !linux

package main

import (
	"context"
	"encoding/json/jsontext"
	audit "github.com/radmike78/scanner/internal/imageaudit"
)

func retain(context.Context, *jsontext.Decoder, *audit.Result, []byte, string, string) error {
	return invalid
}

func retainedWorker(context.Context, []byte, string) (map[string][]byte, error) { return nil, invalid }
