package automation

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type checkFunc func(context.Context, string, request) (observation, error)

func (f checkFunc) preflight(ctx context.Context, image string, r request) (observation, error) {
	return f(ctx, image, r)
}

func lab(t *testing.T, change string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	put := func(name string, b []byte) []byte {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
		return b
	}
	data := func(name string, v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return put(name, b)
	}
	producer, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	authority, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if change == "same" {
		authority, key = producer, priv
	}
	der, err := x509.MarshalPKIXPublicKey(producer)
	if err != nil {
		t.Fatal(err)
	}
	put("producer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	inv := inventory{"tenant", "lab", strings.Repeat("a", 64), "ansible-runner", hex.EncodeToString(authority)}
	if change == "target" {
		inv.Target = "other"
	}
	if change == "remote" {
		inv.Provider = "awx"
	}
	cfg := data("inventory.json", inv)
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	status := "complete"
	if change == "gap" {
		status = "partial"
	}
	snap := put("snapshot.json", []byte(fmt.Sprintf(`{"schema":"krino.snapshot/v1","captured_at":%q,"assets":[{"id":"lab","kind":"host","application":"test","maintenance":{"owner":"ops","window_start":%q,"window_end":%q,"restart":"none","rollback_ref":"discard","redundant":true},"expected":["inventory"],"runs":[{"engine":"inventory","version":"1","feed":"local","status":%q,"observations":[{"advisory":"demo","disposition":"affected","component":"base-files","package_scope":{"ecosystem":"deb","distribution":"debian-13","platform":"linux/amd64","stream":"trixie"},"installed":"1","proposal":"base-files=2"}]}]}]}`, at(-time.Minute), at(10*time.Minute), at(time.Hour), status)))
	put("snapshot.sig", ed25519.Sign(priv, snap))
	coverage := put("coverage.json", []byte(fmt.Sprintf(`{"schema":"krino.coverage/v1","producer_key_sha256":%q,"valid_from":%q,"expires_at":%q,"max_age_seconds":3600,"assets":[{"id":"lab","kind":"host","application":"test","engines":[{"engine":"inventory","version":"1","feed":"local"}]}]}`, digest(der), at(-time.Hour), at(time.Hour))))
	a := permit{nil, "krino.lab-preflight/v1", digest(cfg), digest(snap), digest(coverage), strings.Repeat("b", 64), now, now.Add(5 * time.Minute), "base-files", "1", "2"}
	switch change {
	case "boundary":
		a.Expires = now.Add(10 * time.Minute).Truncate(time.Second)
	case "during":
		a.Expires = now.Add(11 * time.Minute)
	case "expired":
		a.Expires = now
	case "candidate":
		a.Candidate = "3"
	case "scope":
		a.Inventory = digest(nil)
	case "injection":
		a.Package = "--version"
	case "snapshot":
		put("snapshot.sig", make([]byte, 64))
	}
	permitRaw := data("permit.json", a)
	put("permit.sig", ed25519.Sign(key, permitRaw))
	if change == "tamper" {
		put("permit.json", append(permitRaw, ' '))
	}
	return dir
}

func TestRejectBeforeDispatch(t *testing.T) {
	for _, change := range []string{"boundary", "during", "expired", "same", "candidate", "target", "remote", "scope", "gap", "injection", "tamper", "snapshot"} {
		t.Run(change, func(t *testing.T) {
			if _, err := run(t.Context(), lab(t, change), checkFunc(func(context.Context, string, request) (observation, error) {
				t.Fatal("dispatched")
				return observation{}, nil
			})); err == nil {
				t.Fatal("accepted invalid request")
			}
		})
	}
}

func TestPreflightReceipt(t *testing.T) {
	for _, mode := range []string{"ok", "missing", "health", "substitute", "cancel", "error"} {
		t.Run(mode, func(t *testing.T) {
			dir := lab(t, "")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			called := 0
			f := checkFunc(func(_ context.Context, image string, r request) (observation, error) {
				called++
				if image != strings.Repeat("a", 64) || r.Package != "base-files" || r.Candidate != "2" {
					t.Fatal("wrong job")
				}
				o := observation{nil, r.Request, stages, "preflight_passed"}
				switch mode {
				case "missing":
					o.Completed = stages[:4]
				case "health":
					o.State = "failed"
				case "substitute":
					o.Request = "other"
				case "cancel":
					cancel()
				case "error":
					return o, failed
				}
				return o, nil
			})
			result, err := run(ctx, dir, f)
			if (err == nil) != (mode == "ok") || called != 1 || (result.State == "preflight_passed") != (mode == "ok") {
				t.Fatal(result, err, called)
			}
			if _, err = run(t.Context(), dir, f); err == nil || called != 1 {
				t.Fatal("replayed")
			}
			if _, err = os.Stat(filepath.Join(dir, strings.Repeat("b", 64)+".result")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRacingReservations(t *testing.T) {
	dir := lab(t, "")
	var calls atomic.Int32
	f := checkFunc(func(context.Context, string, request) (observation, error) {
		calls.Add(1)
		return observation{}, failed
	})
	done := make(chan struct{}, 8)
	for range 8 {
		go func() { _, _ = run(t.Context(), dir, f); done <- struct{}{} }()
	}
	for range 8 {
		<-done
	}
	if calls.Load() != 1 {
		t.Fatal("reservation race")
	}
}
