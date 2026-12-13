// Command krino-platform manages the optional durable assessment queue.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/platform"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		// Never log database errors, inputs, role names, tickets or file paths.
		slog.Error("platform command failed", "stage", stage(err))
		os.Exit(1)
	}
}

type failure string

func (e failure) Error() string { return string(e) }
func stage(err error) string {
	var f failure
	if errors.As(err, &f) {
		return string(f)
	}
	return "database or operation"
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 1 {
		return failure("expected a command")
	}
	op := args[0]
	if op == "stage" && len(args) == 2 {
		return stageCredentials("/projected", "/run/krino", args[1])
	}
	fs := flag.NewFlagSet("krino-platform "+op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "", "absolute path to private connection file")
	var login, tenant, role, path, feed, job, format, previous, consolePath string
	var after int64
	var need platform.Budget
	var ttl, attempts, cache int
	var once bool
	if op == "worker" || op == "submit" {
		fs.IntVar(&need.CPU, "cpu", 250, "CPU millicores")
		fs.IntVar(&need.Memory, "memory", 128, "memory MiB")
		fs.IntVar(&need.Scratch, "scratch", 0, "scratch MiB")
	}
	switch op {
	case "migrate", "history", "fleet", "reap":
	case "ready":
		fs.StringVar(&role, "role", "", "require a particular database role")
	case "enroll":
		fs.StringVar(&login, "login", "", "existing PostgreSQL login")
		fs.StringVar(&tenant, "tenant", "", "tenant identifier")
		fs.StringVar(&role, "role", "", "manager, worker, reader or console")
	case "submit":
		fs.StringVar(&path, "input", "", "private saved assessment file")
		fs.StringVar(&format, "format", "snapshot", "snapshot or results")
		fs.StringVar(&feed, "revision", "", "SHA-256 of verified feed and configuration manifest")
		fs.IntVar(&ttl, "timeout", 3600, "job lifetime in seconds including queue")
		fs.IntVar(&attempts, "attempts", 3, "maximum attempts")
		fs.IntVar(&cache, "cache", 0, "max age in seconds for complete saved result reuse")
	case "worker":
		fs.BoolVar(&once, "once", false, "process at most one job and drain")
	case "console", "inventory", "cancel", "snapshot", "report":
		if op == "console" {
			fs.StringVar(&consolePath, "console-config", "", "private TLS and role config")
		}
		fs.StringVar(&job, "job", "", "job UUID")
		if op == "report" {
			fs.StringVar(&format, "format", "json", "json, html, xlsx, csv or dashboard")
			fs.StringVar(&previous, "previous", "", "earlier job UUID")
		}
	case "audit":
		fs.Int64Var(&after, "after", 0, "last sequence received")
	default:
		return failure("expected migrate, enroll, ready, console, submit, worker, cancel, reap, history, inventory, fleet, audit, snapshot or report")
	}
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(os.Stderr)
		fs.PrintDefaults()
		return err
	} else if err != nil || fs.NArg() != 0 || *config == "" {
		return failure("invalid options")
	}
	s, err := platform.Open(ctx, *config)
	if err != nil {
		return failure("private configuration, transport or login")
	}
	defer s.Close()
	if op == "migrate" {
		return s.Migrate(ctx)
	}
	if op == "enroll" {
		return s.Enroll(ctx, login, tenant, role)
	}
	if _, kind, err := s.Ready(ctx); err != nil || op == "ready" && role != "" && role != kind {
		return failure("schema version or membership")
	}
	switch op {
	case "ready":
		return nil
	case "submit":
		raw, err := platform.Private(path, 4<<20)
		if err != nil {
			return failure("input must be a private regular file")
		}
		receipt, err := s.Submit(ctx, platform.Request{Source: raw, Format: format, Feed: feed, Need: need, Timeout: ttl, Attempts: attempts, CacheSeconds: cache})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(receipt)
	case "worker":
		return serveWorker(ctx, s, need, once)
	case "cancel":
		ok, err := s.Cancel(ctx, job)
		if err != nil || !ok {
			return failure("no cancellable job")
		}
		return nil
	case "reap":
		return s.Reap(ctx)
	case "fleet", "audit", "history", "inventory":
		data, err := s.List(ctx, op, job, after)
		if err != nil {
			return err
		}
		_, err = out.Write(data)
		return err
	case "console":
		backend, err := s.Reviews(ctx, job)
		if err != nil {
			return err
		}
		return console.ServeBackend(ctx, consolePath, backend)
	case "snapshot", "report":
		body, p, err := s.Evidence(ctx, job)
		if err != nil {
			return err
		}
		if op == "snapshot" {
			_, err = out.Write(body)
			return err
		}
		if previous != "" {
			_, old, err := s.Evidence(ctx, previous)
			if err != nil {
				return err
			}
			if err = p.Compare(old); err != nil {
				return err
			}
		}
		if format == "dashboard" {
			return console.Render(out, p, console.Session{})
		}
		return p.Write(out, format)
	}
	return failure("command")
}

func serveWorker(ctx context.Context, s *platform.Store, capacity platform.Budget, once bool) error {
	w, err := s.Register(ctx, capacity)
	if err != nil {
		return err
	}
	defer func() {
		end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if w.Drain(end) != nil {
			slog.Warn("worker drain unavailable")
		}
	}()
	for ctx.Err() == nil {
		state, err := w.Process(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if state != "idle" {
			slog.Info("assessment job", "state", state)
		}
		if once {
			if state == "failed" || state == "discarded" {
				return fmt.Errorf("job %s", state)
			}
			return nil
		}
		if state == "idle" {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
		}
	}
	return nil
}
