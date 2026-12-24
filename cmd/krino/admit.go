package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/radmike78/scanner/pkg/admission"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/reeval"
	"github.com/radmike78/scanner/pkg/registry"
)

// admitCmd runs the validating admission webhook: before Kubernetes runs a
// workload, the images it names are looked up in the scan store and
// refused, warned about or admitted under the policy. It needs no
// Kubernetes permissions: the API server calls it.
func admitCmd(args []string) error {
	fs := flag.NewFlagSet("admit", flag.ContinueOnError)
	storeDir := fs.String("store", "", "scan store written by krino scan --registry / --store (required)")
	listen := fs.String("listen", ":8443", "address to serve HTTPS on")
	certFile := fs.String("tls-cert", "", "serving certificate (PEM); re-read when it changes, so cert-manager can rotate it")
	keyFile := fs.String("tls-key", "", "its private key (PEM)")
	path := fs.String("file", "", "integrations file, for registry credentials used to resolve tags")
	reload := fs.Duration("reload", 30*time.Second, "how often to re-read the store")
	resolveTimeout := fs.Duration("resolve-timeout", 5*time.Second, "time allowed to resolve a tag to its digest")
	group := fs.String("break-glass-group", "", "exact Kubernetes group allowed to request emergency admission (disabled by default)")
	ownedPods := fs.Bool("check-owned-pods", false, "also check owned pods in audit mode (always checked in enforcement)")
	exempt := multiFlag{"kube-system"}
	fs.Var(&exempt, "exempt-namespace", "namespace admitted without checks (repeatable; kube-system by default)")
	pol := policyFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *storeDir == "" || *certFile == "" || *keyFile == "" {
		return fmt.Errorf("usage: krino admit --store DIR --tls-cert FILE --tls-key FILE [--enforce]")
	}
	policy := pol()
	if fs.NArg() != 0 || *reload <= 0 || *resolveTimeout <= 0 || policy.MaxAge < 0 || !slices.Contains([]string{"act", "schedule", "none"}, policy.BlockOn) || !slices.Contains([]string{"warn", "deny", "allow"}, policy.Unscanned) || !slices.Contains([]string{"warn", "deny", "allow"}, policy.UnreadModels) || strings.TrimSpace(*group) != *group || strings.HasPrefix(*group, "system:") || *group == "*" {
		return fmt.Errorf("invalid admission policy, durations or break-glass group")
	}
	store, err := reeval.NewFileStore(*storeDir)
	if err != nil {
		return err
	}
	load := func() (*admission.Index, error) {
		recs, err := store.List()
		if err != nil {
			return nil, err
		}
		return admission.NewIndex(recs), nil
	}
	ix, err := load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var all []integrate.Integration
	if list, err := integrationStore(*path).List(); err == nil {
		all = list
	}
	kc, _, err := registry.Auth{Integrations: integrate.Keychain(ctx, all)}.Keychain()
	if err != nil {
		return err
	}
	ex := map[string]bool{}
	for _, n := range exempt {
		ex[n] = true
	}
	wh := &admission.Webhook{BreakGlassGroup: *group, Index: ix, Policy: policy, Exempt: ex, CheckOwnedPods: *ownedPods, Log: os.Stderr,
		Resolver: &admission.RegistryResolver{Keychain: kc, Timeout: *resolveTimeout}}

	go func() {
		t := time.NewTicker(*reload)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := load(); err != nil {
					fmt.Fprintf(os.Stderr, "store reload failed, keeping the last one: %v\n", err)
				} else {
					ix.Replace(n)
				}
			}
		}
	}()

	certs := &certReloader{cert: *certFile, key: *keyFile}
	if _, err := certs.get(nil); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/validate", wh)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok: %d image digests in the store\n", ix.Len())
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.get}}
	serveDone := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		select {
		case <-serveDone:
			done <- nil
			return
		case <-ctx.Done():
		}
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdown)
		if err != nil {
			err = errors.Join(err, srv.Close())
		}
		done <- err
	}()
	mode := "audit: failing images are admitted with a warning"
	if policy.Enforce {
		mode = "enforcing: failing images are refused"
	}
	fmt.Fprintf(os.Stderr, "krino admit on %s, %d image digests in %s; %s\n", *listen, ix.Len(), *storeDir, mode)
	serveErr := srv.ListenAndServeTLS("", "")
	close(serveDone)
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	}
	return errors.Join(serveErr, <-done)
}

// certReloader serves the certificate on disk, re-reading it when its
// modification time changes.
type certReloader struct {
	cert, key string
	mu        sync.Mutex
	loaded    *tls.Certificate
	mod       time.Time
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	fi, err := os.Stat(c.cert)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded != nil && fi.ModTime().Equal(c.mod) {
		return c.loaded, nil
	}
	pair, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		if c.loaded != nil {
			return c.loaded, nil // mid-rotation: keep serving the last good one
		}
		return nil, err
	}
	c.loaded, c.mod = &pair, fi.ModTime()
	return c.loaded, nil
}
