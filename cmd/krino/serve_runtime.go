package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/kube"
)

func serveRuntime(args []string) error {
	fs := flag.NewFlagSet("integrate serve-runtime", flag.ContinueOnError)
	config := fs.String("config", "", "private approved reader and optional disposable worker policy")
	socketRoot := fs.String("channel", "", "absolute private Unix socket directory")
	inspect := fs.Bool("inspect", false, "validate policy and print reader fingerprint without starting a worker")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fail := errors.New("invalid private runtime policy or channel")
	if fs.NArg() != 0 || *inspect && *socketRoot != "" {
		return fail
	}
	body, err := privatefile.Read(*config, 2<<20)
	var policy kube.RelayPolicy
	if err != nil || json.Unmarshal(body, &policy, json.RejectUnknownMembers(true)) != nil {
		return fail
	}
	relay, err := kube.NewRuntimeRelay(policy)
	if err != nil {
		return fail
	}
	defer relay.Close()
	if *inspect {
		fmt.Println(relay.Pin())
		return nil
	}
	info, err := os.Lstat(*socketRoot)
	if err != nil || !filepath.IsAbs(*socketRoot) || !info.IsDir() || info.Mode().Perm() != 0700 {
		return fail
	}
	// The processor can see the entire channel. Keep the private policy,
	// checkpoints and any trial journal out of this tree, including aliases.
	for _, path := range []string{*config, policy.Archive} {
		if path != "" && !outsideRuntimeChannel(*socketRoot, path) {
			return fail
		}
	}
	if policy.Canary != nil && !outsideRuntimeChannel(*socketRoot, policy.Canary.Worker.Journal) {
		return fail
	}
	socket := filepath.Join(*socketRoot, "worker.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		return fail
	}
	defer l.Close()
	if os.Chmod(socket, 0600) != nil {
		return fail
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	relay.StartReconciliation()
	srv := &http.Server{Handler: relay, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	select {
	case <-ctx.Done():
		limit, stop := context.WithTimeout(context.Background(), 12*time.Second)
		defer stop()
		return srv.Shutdown(limit)
	case <-done:
		return errors.New("runtime relay stopped")
	}
}

func outsideRuntimeChannel(root, child string) bool {
	dir, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	path, err := filepath.EvalSymlinks(child)
	if err != nil {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(dir, abs)
	return err == nil && !filepath.IsLocal(rel)
}
