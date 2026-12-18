// Command krino-local is the network-isolated evaluation processor. Its only
// listener is on a private named volume shared with the authenticated UI.
package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
)

const socket = "/channel/private/api.sock"

func serve(ctx context.Context) error {
	manager, err := platform.Open(ctx, "/peer/manager")
	if err != nil {
		return err
	}
	defer func() {
		if manager.Close() != nil {
			log.Print("Manager close failed")
		}
	}()
	processor, err := platform.Open(ctx, "/peer/processor")
	if err != nil {
		return err
	}
	defer func() {
		if processor.Close() != nil {
			log.Print("Worker close failed")
		}
	}()
	reviews, err := platform.Open(ctx, "/peer/reviews")
	if err != nil {
		return err
	}
	defer func() {
		if reviews.Close() != nil {
			log.Print("Review close failed")
		}
	}()
	for db, role := range map[*platform.Store]string{manager: "manager", processor: "worker", reviews: "console"} {
		tenant, kind, e := db.Ready(ctx)
		if e != nil || tenant != "local" || kind != role {
			return errors.New("wrong workspace identity")
		}
	}
	// A killed worker retains a 30-second lease. Never force another worker out.
	var worker *platform.Worker
	for attempt := 0; attempt < 18; attempt++ {
		worker, err = processor.Register(ctx, platform.Budget{CPU: 750, Memory: 384})
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		return err
	}
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if worker.Drain(stop) != nil {
			log.Print("Worker drain failed")
		}
	}()
	if err = os.MkdirAll("/channel/private", 0700); err != nil {
		return err
	}
	// Registration is exclusive. A stale socket can survive an interrupted stop.
	if err = os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	queueCtx, stopQueue := context.WithCancel(ctx)
	drained := make(chan struct{})
	go func() { defer close(drained); runAuditQueue(queueCtx, manager, imageaudit.Socket) }()
	defer func() { stopQueue(); <-drained }()
	server := &http.Server{Handler: routes(manager, reviews), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if server.Shutdown(stop) != nil {
			log.Print("Workspace shutdown incomplete")
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err = <-failed:
			return err
		case <-time.After(600 * time.Millisecond):
			if _, err = worker.Process(ctx); err != nil && ctx.Err() == nil {
				return err
			}
		}
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if serve(ctx) != nil && ctx.Err() == nil {
		log.Fatal("Workspace unavailable. Check database readiness and worker registration.")
	}
}
