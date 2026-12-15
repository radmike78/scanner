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

func labPreflight(args []string) error { return runLab(args, false) }
func packageLab(args []string) error   { return runLab(args, true) }
func runLab(args []string, trial bool) error {
	if len(args) != 2 || args[0] != "--state" || args[1] == "" {
		return errors.New("expected --state PRIVATE_DIR")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	action := automation.Check
	if trial {
		action = automation.PackageLab
	}
	receipt, err := action(ctx, args[1])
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
