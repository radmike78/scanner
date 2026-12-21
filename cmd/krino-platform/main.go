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

	strict "encoding/json/v2"
	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/registry"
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

type registryEventFiles struct{ policy, event, signature string }

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 1 {
		return failure("expected a command")
	}
	op := args[0]
	if op == "registry-transfer" && len(args) == 1 {
		return transfer(ctx)
	}
	if op == "software-fleet" || op == "software-fleet-report" || op == "software-notices" {
		return fleet(ctx, args, out)
	}
	if op == "software-watch" || op == "software-status" || op == "software-context" {
		return software(ctx, args, out)
	}
	if op == "recovery-manifest" || op == "verify-recovery" {
		return recovery(ctx, args, out)
	}
	if op == "stage" && len(args) == 2 {
		return stageCredentials("/projected", "/run/krino", args[1])
	}
	fs := flag.NewFlagSet("krino-platform "+op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "", "absolute path to private connection file")
	var login, tenant, role, path, feed, job, format, previous, consolePath string
	var stream, policyPath, keyPath, sigPath string
	var index int
	var candidate, lab, permit string
	var files console.TestFiles
	var delivery registryEventFiles
	var interval int
	var after int64
	var need platform.Budget
	var ttl, attempts, cache int
	var once, initial bool
	var prior string
	if op == "track" || op == "renew" || op == "current" || op == "current-console" || op == "stream-ready" {
		fs.StringVar(&stream, "stream", "", "tenant schedule name")
		fs.StringVar(&policyPath, "policy", "", "private approved coverage policy")
		if op != "track" {
			fs.StringVar(&keyPath, "key", "", "private path to trusted producer public key")
		}
	}
	if op == "worker" || op == "submit" || op == "renew" {
		fs.IntVar(&need.CPU, "cpu", 250, "CPU millicores")
		fs.IntVar(&need.Memory, "memory", 128, "memory MiB")
		fs.IntVar(&need.Scratch, "scratch", 0, "scratch MiB")
	}
	switch op {
	case "scan-capacity":
	case "scan-limits":
		fs.StringVar(&path, "input", "", "private tenant scanner limits and current revision")
	case "profile-poll":
		fs.StringVar(&path, "input", "", "private saved results file")
		fs.StringVar(&stream, "profile", "", "saved profile ID")
		fs.IntVar(&interval, "interval", 900, "minimum seconds between submissions")
	case "profile-save":
		fs.StringVar(&path, "input", "", "private profile JSON")
	case "profile-list":
	case "registry-sync", "registry-event":
		fs.StringVar(&path, "input", "", "private connection policy array")
		if op == "registry-event" {
			fs.StringVar(&delivery.policy, "policy", "", "private event subscription")
			fs.StringVar(&delivery.event, "event", "", "private signed tag notification")
			fs.StringVar(&delivery.signature, "signature", "", "private detached signature")
		}
	case "registry-list":
		fs.StringVar(&path, "registry", "", "connection ID for history (default latest per connection)")
	case "stream-ready", "migrate", "history", "fleet", "reap", "streams":
	case "track":
		fs.IntVar(&interval, "interval", 3600, "maximum seconds between captures")
	case "renew":
		fs.StringVar(&path, "input", "", "private signed snapshot")
		fs.StringVar(&sigPath, "signature", "", "private path to detached signature")
		fs.IntVar(&ttl, "timeout", 3600, "maximum job lifetime in seconds")
		fs.IntVar(&attempts, "attempts", 3, "maximum attempts")
	case "current-console":
		fs.StringVar(&consolePath, "console-config", "", "private read-only TLS and role config")
	case "current":
		fs.StringVar(&format, "format", "json", "json, html, xlsx, csv or dashboard")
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
	case "test-order", "exercise-test", "verify-test":
		fs.StringVar(&job, "job", "", "baseline assessment UUID")
		fs.StringVar(&consolePath, "console-config", "", "private console config with exact checkpoint")
		fs.IntVar(&index, "index", -1, "zero-based finding")
		fs.StringVar(&candidate, "candidate", "", "approved candidate sha256 digest")
		if op == "exercise-test" {
			fs.StringVar(&lab, "lab", "", "private loopback mTLS lab profile")
			fs.StringVar(&permit, "permit", "", "exact order detached signature")
		}
		if op == "verify-test" {
			fs.StringVar(&files.TestLog, "test-log", "", "retained test log")
			fs.StringVar(&files.RollbackLog, "rollback-log", "", "retained rollback log")
			fs.StringVar(&files.Runner, "runner-key", "", "trusted runner public key")
			fs.StringVar(&files.Receipt, "receipt", "", "test receipt")
			fs.StringVar(&files.Signature, "receipt-signature", "", "detached runner signature")
			fs.StringVar(&files.Assessor, "key", "", "trusted assessor public key")
			fs.StringVar(&files.Snapshot, "input", "", "candidate snapshot")
			fs.StringVar(&files.SnapshotSignature, "signature", "", "detached snapshot signature")
			fs.StringVar(&files.Policy, "policy", "", "approved coverage policy")
		}
	case "console", "review-checkpoint", "inventory", "cancel", "snapshot", "report":
		if op == "console" || op == "review-checkpoint" {
			fs.StringVar(&consolePath, "console-config", "", "private TLS and role config")
		}
		fs.StringVar(&job, "job", "", "job UUID")
		if op == "report" {
			fs.StringVar(&format, "format", "json", "json, html, xlsx, csv or dashboard")
			fs.StringVar(&previous, "previous", "", "earlier job UUID")
		}
	case "audit-backup":
		fs.StringVar(&path, "output", "", "new private absolute archive path")
		fs.StringVar(&prior, "prior", "", "independently retained previous checkpoint")
		fs.BoolVar(&initial, "initial", false, "first export only, no prior checkpoint")
	case "verify-audit":
		fs.StringVar(&path, "input", "", "absolute archive path")
		fs.StringVar(&prior, "checkpoint", "", "independently retained checkpoint")
	case "audit":
		fs.Int64Var(&after, "after", 0, "last sequence received")
	default:
		return failure("expected scan-capacity, scan-limits, profile-save, profile-list, profile-poll, registry-sync, registry-event, registry-list, migrate, enroll, ready, software-fleet, software-fleet-report, software-notices, software-context, software-watch, software-status, track, renew, current, current-console, test-order, exercise-test, verify-test, stream-ready, streams, console, submit, worker, cancel, reap, history, inventory, fleet, audit, audit-backup, verify-audit, recovery-manifest, verify-recovery, review-checkpoint, snapshot or report")
	}
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(os.Stderr)
		fs.PrintDefaults()
		return err
	} else if err != nil || fs.NArg() != 0 || op != "verify-audit" && *config == "" {
		return failure("invalid options")
	}
	if op == "verify-audit" {
		if *config != "" {
			return failure("offline verification takes no login")
		}
		a, err := platform.ReadAnchor(prior)
		if err != nil {
			return err
		}
		return platform.VerifyAudit(path, a)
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
	case "scan-capacity":
		v, err := s.ScanCapacity(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(v)
	case "scan-limits":
		raw, err := platform.Private(path, 4096)
		var limits struct {
			Tenant   string `json:"tenant"`
			Revision *int64 `json:"revision"`
			platform.ScanResources
		}
		if err != nil || strict.Unmarshal(raw, &limits, strict.RejectUnknownMembers(true)) != nil || limits.Revision == nil || *limits.Revision < 0 {
			return failure("scanner limit configuration")
		}
		v, err := s.SetScanLimits(ctx, platform.ScanLimits{Tenant: limits.Tenant, Revision: *limits.Revision, ScanResources: limits.ScanResources})
		if err != nil {
			return failure("scanner limits denied, invalid, stale or busy")
		}
		return json.NewEncoder(out).Encode(v)
	case "profile-save":
		b, e := platform.Private(path, 4096)
		var profile platform.Profile
		if e != nil || strict.Unmarshal(b, &profile, strict.RejectUnknownMembers(true)) != nil {
			return failure("profile configuration")
		}
		return s.SaveProfile(ctx, profile)
	case "profile-list":
		profiles, e := s.Profiles(ctx)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(profiles)
	case "profile-poll":
		b, e := platform.Private(path, 4<<20)
		if e != nil {
			return failure("private report required")
		}
		state, e := s.PollProfile(ctx, stream, interval, b)
		if e != nil {
			return e
		}
		if state == "outdated" {
			return failure("outdated report")
		}
		return json.NewEncoder(out).Encode(state)
	case "registry-sync", "registry-event":
		b, err := platform.Private(path, 65536)
		var sources []registry.Connection
		if err != nil || strict.Unmarshal(b, &sources, strict.RejectUnknownMembers(true)) != nil || len(sources) < 1 || len(sources) > 16 {
			return failure("registry configuration")
		}
		tenant, kind, err := s.Ready(ctx)
		seen := map[string]bool{}
		for _, item := range sources {
			if err != nil || kind != "manager" || tenant != item.Tenant || !item.Valid() || seen[item.ID] {
				return failure("registry scope")
			}
			seen[item.ID] = true
		}
		if op == "registry-event" {
			source, err := delivery.consume(ctx, b, sources)
			if err != nil {
				return err
			}
			sources = []registry.Connection{source}
		}
		states := map[string]string{}
		failed := false
		for _, item := range sources {
			status, e := s.PollRegistry(ctx, item)
			if e != nil {
				status = "failed"
			}
			states[item.ID] = status
			failed = failed || (status != "connected" && status != "empty" && status != "not_due_or_busy")
		}
		if json.NewEncoder(out).Encode(states) != nil || failed {
			return failure("registry discovery incomplete")
		}
		return nil
	case "registry-list":
		b, e := s.List(ctx, "registries", path, 0)
		if e != nil {
			return e
		}
		_, e = out.Write(b)
		return e
	case "ready":
		return nil
	case "track", "renew", "current", "current-console", "stream-ready":
		policy, err := platform.Private(policyPath, 4<<20)
		if err != nil {
			return err
		}
		if op == "track" {
			return s.Track(ctx, stream, policy, interval)
		}
		key, err := platform.Private(keyPath, 4096)
		if err != nil {
			return err
		}
		if op == "current-console" || op == "stream-ready" {
			source, err := s.ReadStream(ctx, stream, policy, key)
			if err != nil {
				return err
			}
			if op == "stream-ready" {
				check, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				_, err := source.Read(check)
				return err
			}
			return console.ServeCurrent(ctx, consolePath, source)
		}
		if op == "current" {
			p, err := s.Current(ctx, stream, policy, key)
			if err != nil {
				return err
			}
			if format == "dashboard" {
				return console.Render(out, p, console.Session{})
			}
			return p.Write(out, format)
		}
		raw, err := platform.Private(path, 4<<20)
		if err != nil {
			return err
		}
		sig, err := platform.Private(sigPath, 64)
		if err != nil {
			return err
		}
		rec, err := s.Renew(ctx, stream, policy, key, sig, platform.Request{Format: "snapshot", Source: raw, Need: need, Timeout: ttl, Attempts: attempts})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(rec)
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
	case "fleet", "audit", "history", "inventory", "streams":
		data, err := s.List(ctx, op, job, after)
		if err != nil {
			return err
		}
		_, err = out.Write(data)
		return err
	case "audit-backup":
		if initial == (prior != "") {
			return failure("select initial or prior checkpoint")
		}
		var expected *platform.Anchor
		if prior != "" {
			a, err := platform.ReadAnchor(prior)
			if err != nil {
				return err
			}
			expected = &a
		}
		result, err := s.AuditArchive(ctx, path, expected)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "console", "review-checkpoint", "test-order", "exercise-test", "verify-test":
		backend, err := s.Reviews(ctx, job)
		if err != nil {
			return err
		}
		if op == "test-order" || op == "exercise-test" || op == "verify-test" {
			order, err := console.DatabaseTestOrder(consolePath, backend, index, candidate)
			if err != nil {
				return err
			}
			var data []byte
			if op == "verify-test" {
				data, err = console.VerifyCandidate(order, files)
			} else if op == "exercise-test" {
				data, err = console.ExerciseTest(ctx, order, lab, permit)
				if errors.Is(err, console.ErrRollback) {
					return failure("lab recovery unconfirmed, isolate slot and verify baseline")
				}
				if errors.Is(err, console.ErrTrial) {
					return failure("lab test failed, baseline confirmed")
				}
			} else {
				data, err = order.Bytes()
			}
			if err != nil {
				return err
			}
			_, err = out.Write(data)
			return err
		}
		if op == "review-checkpoint" {
			cp, err := console.ExportDatabaseCheckpoint(consolePath, backend)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(out, cp)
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
	// Check for another burst promptly after useful work. Keep the
	// established two-second polling rate on a dormant queue.
	const floor = 125 * time.Millisecond
	delay := floor
	for ctx.Err() == nil {
		state, err := w.Process(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if state != "idle" {
			delay = floor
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
			case <-time.After(delay):
				delay = min(2*time.Second, delay*2)
			}
		}
	}
	return nil
}
