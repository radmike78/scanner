package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/radmike78/scanner/pkg/kubeclient"
	"github.com/radmike78/scanner/pkg/operator"
)

func operatorCmd(args []string) error {
	fs := flag.NewFlagSet("operator", flag.ContinueOnError)
	falco := fs.String("falco-input", "", "private independently signed Falco export")
	handoff := fs.String("handoff-dir", "", "private signed inventory output directory")
	policy := fs.String("handoff-policy", "", "private administrator-approved pod policy")
	key := fs.String("handoff-key", "", "private Ed25519 PKCS8 file")
	once := fs.Bool("once", false, "reconcile once and exit")
	interval := fs.Duration("interval", time.Minute, "delay between namespace reconciliations")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *interval < 10*time.Second || *interval > 15*time.Minute {
		return errors.New("expected operator [--once] [--interval 10s..15m]")
	}
	const sa = "/var/run/secrets/kubernetes.io/serviceaccount/"
	ca, err := os.ReadFile(sa + "ca.crt")
	if err != nil {
		return err
	}
	ns, err := os.ReadFile(sa + "namespace")
	if err != nil {
		return err
	}
	c, err := operator.NewController(strings.TrimSpace(string(ns)), kubeclient.Config{
		Server: "https://kubernetes.default.svc", CAData: ca, Timeout: 10 * time.Second,
		TokenSource: func(context.Context) (string, time.Time, error) {
			b, err := os.ReadFile(sa + "token")
			token := strings.TrimSpace(string(b))
			if err != nil || token == "" {
				return "", time.Time{}, errors.New("service account token unavailable")
			}
			return token, time.Now(), nil // reopen projected tokens on the next request
		},
	})
	if err != nil {
		return err
	}
	if *handoff != "" || *key != "" || *policy != "" {
		if err := c.ConfigureHandoff(*policy, *key, *handoff); err != nil {
			return err
		}
	}
	if err := c.ConfigureFalco(*falco); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	backoff := *interval
	for {
		err = c.Reconcile(ctx, time.Now().UTC())
		if ctx.Err() != nil {
			return nil
		}
		if *once {
			return err
		}
		if err != nil {
			slog.Error("operator pass incomplete", "error", err)
			backoff *= 2
			if backoff > 15*time.Minute {
				backoff = 15 * time.Minute
			}
		} else {
			slog.Info("operator inventory reconciled")
			backoff = *interval
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
	}
}

func falcoCmd(args []string) error {
	fs := flag.NewFlagSet("falco-export", flag.ContinueOnError)
	policy := fs.String("policy", "", "private approved pod policy")
	key := fs.String("key", "", "private sensor Ed25519 PKCS8 file")
	input := fs.String("input", "", "private filtered Falco JSON Lines file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	proof, err := operator.ExportFalco(*policy, *key, *input, time.Now())
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(proof)
	return err
}
