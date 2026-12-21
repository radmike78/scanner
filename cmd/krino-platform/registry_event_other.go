//go:build !linux

package main

import (
	"context"

	"github.com/radmike78/scanner/pkg/registry"
)

func (registryEventFiles) consume(context.Context, []byte, []registry.Connection) (registry.Connection, error) {
	return registry.Connection{}, failure("registry events require a Linux reader")
}
