package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/radmike78/scanner/internal/automation"
)

func labPreflight(args []string) error {
	if len(args) != 2 || args[0] != "--state" || args[1] == "" {
		return errors.New("expected lab-preflight --state PRIVATE_DIR")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	receipt, err := automation.Check(ctx, args[1])
	if receipt.Permit != "" {
		err = errors.Join(err, writeReceipt(os.Stdout, receipt))
	}
	return err
}

func writeReceipt(out io.Writer, receipt automation.Receipt) error {
	data, err := receipt.Encode()
	if err != nil {
		return err
	}
	_, err = out.Write(append(data, '\n'))
	return err
}
