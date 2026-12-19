package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/registry"
)

// Only the dedicated transfer container has registry egress. Its volume
// contains no database login, audit inputs or worker control socket.
func transfer(ctx context.Context) error {
	const denied = failure("approved OCI transfer unavailable")
	if os.Getuid() == 0 {
		return denied
	}
	raw, err := privatefile.Read("/grant/policy.json", 64<<10)
	if err != nil {
		return denied
	}
	relay, err := registry.NewRelay(raw, os.Getenv("KRINO_TRANSFER_PIN"), time.Now())
	if err != nil {
		return denied
	}
	sock := registry.RelaySocket
	if os.MkdirAll(filepath.Dir(sock), 0700) != nil {
		return denied
	}
	if st, e := os.Lstat(sock); e == nil && (st.Mode()&os.ModeSocket == 0 || os.Remove(sock) != nil) {
		return denied
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return denied
	}
	defer l.Close()
	srv := http.Server{Handler: relay, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 58 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
	srv.SetKeepAlivesEnabled(false)
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if e := srv.Serve(l); e != http.ErrServerClosed {
		return denied
	}
	return nil
}
