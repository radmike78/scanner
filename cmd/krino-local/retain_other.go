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
