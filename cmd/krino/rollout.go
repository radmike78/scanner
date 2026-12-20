package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/kube"
)

// stage-workload uses a dedicated worker configuration, never an ambient
// kubeconfig or a general cluster credential from the assessment service.
func rolloutCmd(args []string) error {
	fs := flag.NewFlagSet("stage-workload", flag.ContinueOnError)
	config := fs.String("config", "", "private disposable staging configuration")
	request := fs.String("request", "", "private source, review and approvals")
	messages := fs.Bool("messages", false, "print base64 approval messages using public authority data only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	invalid := errors.New("expected absolute private configuration and rollout request files")
	if fs.NArg() != 0 {
		return invalid
	}
	raw, err := privatefile.Read(*request, 512<<10)
	var q kube.RolloutRequest
	if err != nil || json.Unmarshal(raw, &q, json.RejectUnknownMembers(true)) != nil {
		return invalid
	}
	raw, err = privatefile.Read(*config, 128<<10)
	var cfg kube.RolloutConfig
	if err != nil || json.Unmarshal(raw, &cfg, json.RejectUnknownMembers(true)) != nil {
		return invalid
	}
	if *messages {
		stage, recovery, err := kube.RolloutMessages(cfg.Authority, q)
		if err != nil {
			return err
		}
		return json.MarshalWrite(os.Stdout, map[string][]byte{"stage": stage, "recovery": recovery}, json.Deterministic(true))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	out, err := kube.RunRollout(ctx, cfg, q)
	if len(out) > 0 {
		if _, writeErr := fmt.Fprintln(os.Stdout, string(out)); writeErr != nil {
			return writeErr
		}
	}
	return err
}
