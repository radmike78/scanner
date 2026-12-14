package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/radmike78/scanner/internal/console"
)

func serveConsole(args []string) error {
	if len(args) != 2 || args[0] != "--config" {
		return errors.New("expected console --config ABSOLUTE_PATH")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return console.Serve(ctx, args[1])
}

func consoleState(args []string) error {
	fs := flag.NewFlagSet("console-state", flag.ContinueOnError)
	cfg := fs.String("config", "", "private console configuration")
	tenant := fs.String("tenant", "", "tenant identifier")
	archive := fs.String("archive", "", "absolute archive path")
	expected := fs.String("expect-sha256", "", "independently retained SHA-256 of the encrypted archive, mandatory for restore")
	key := fs.String("key", "", "private 32-byte backup key file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("expected console-state flags followed by preflight, checkpoint, backup, check or restore")
	}
	switch fs.Arg(0) {
	case "checkpoint":
		if fs.NFlag() != 2 || *cfg == "" || *tenant == "" {
			return errors.New("checkpoint requires only --config and --tenant")
		}
		value, err := console.ExportCheckpoint(*cfg, *tenant)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, value)
		return err
	case "preflight":
		if fs.NFlag() != 1 || *cfg == "" {
			return errors.New("preflight requires only --config")
		}
		return console.Preflight(*cfg)
	case "backup", "check", "restore":
	default:
		return errors.New("unsupported state operation")
	}
	n, err := console.Archive(*cfg, *tenant, fs.Arg(0), *archive, *key, *expected)
	if err == nil {
		fmt.Printf("Review events verified: %d\n", n)
	}
	return err
}

func deviceReport(args []string) error {
	fs := flag.NewFlagSet("device-report", flag.ContinueOnError)
	path := fs.String("config", "", "private workstation client configuration")
	output := fs.String("output", "", "new private JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *output == "" || *path == "" {
		return errors.New("expected device-report --config PATH --output PATH")
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return errors.New("a private controlling terminal is required")
	}
	defer tty.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	data, err := console.DeviceAssessment(ctx, *path, func(uri, code string) error {
		_, err := fmt.Fprintf(tty, "Open the approved sign-in page %s and enter %s. Never share this code.\n", uri, code)
		return err
	})
	if err != nil {
		return err
	}
	return saveSnapshot(*output, data)
}
