package main

import (
	"context"
	"errors"
	"github.com/radmike78/scanner/internal/console"
	"os"
	"os/signal"
	"syscall"
)

func serveConsole(args []string) error {
	if len(args) != 2 || args[0] != "--config" {
		return errors.New("expected console --config ABSOLUTE_PATH")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return console.Serve(ctx, args[1])
}
