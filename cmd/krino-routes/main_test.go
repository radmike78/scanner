package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func encode(t *testing.T, x any) []byte {
	t.Helper()
	b, e := json.Marshal(x)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func fixture(t *testing.T) (map[string]any, map[string]any, ed25519.PrivateKey) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	spki, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	revision := strings.Repeat("3", 64)
	tests := map[string]string{"settings": strings.Repeat("b", 64), "invoice": strings.Repeat("a", 64)}
	p := map[string]any{
		"schema": "krino.routes/v2", "application": "billing", "basis": "synthetic", "revision_sha256": revision,
		"observer_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
		"issued":       now.Add(-time.Minute), "expires": now.Add(time.Hour), "implementations": tests,
		"cases": []any{
			map[string]any{"id": "invoice", "route": "orders", "control": "properties", "expected_status": 403, "require_audit": true},
			map[string]any{"id": "settings", "route": "preferences", "control": "workflow", "expected_status": 409},
		}}
	inv := map[string]any{"schema": "krino.route-ci/v1", "application": "billing", "revision_sha256": revision, "implementations": tests}
	return p, inv, key
}

func setup(t *testing.T, plan, inv map[string]any) ([]byte, string, []byte) {
	t.Helper()
	b := encode(t, plan)
	return b, fmt.Sprintf("%x", sha256.Sum256(b)), []byte(base64.StdEncoding.EncodeToString(b) + "\n" + string(encode(t, inv)) + "\n")
}

// Real owner CI pipe transport, controlled observations and an ephemeral
// observer signing only the exact terminal record.
func TestRouteCI(t *testing.T) {
	for _, mode := range []string{"complete", "replay", "wrong-harness", "private", "timeout", "cancel", "error"} {
		t.Run(mode, func(t *testing.T) {
			p, inv, key := fixture(t)
			policy, pin, start := setup(t, p, inv)
			ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
			defer stop()
			r, w := io.Pipe()
			defer r.Close()
			defer w.Close()
			rr, ww := io.Pipe()
			defer rr.Close()
			defer ww.Close()
			done := make(chan error, 1)
			go func() { err := record(ctx, pin, r, ww); ww.Close(); done <- err }()
			if _, err := w.Write(start); err != nil {
				t.Fatal(err)
			}
			out := bufio.NewReader(rr)
			var previous string
			for i, id := range []string{"invoice", "settings"} {
				challenge, err := line(out, 1024)
				if err != nil {
					t.Fatal(err)
				}
				req := map[string]string{}
				if json.Unmarshal(challenge, &req) != nil || len(req) != 2 || req["id"] != id || len(req["nonce"]) != 64 || req["nonce"] == previous {
					t.Fatal("unexpected challenge")
				}
				if mode == "timeout" {
					break
				}
				if mode == "cancel" {
					stop()
					break
				}
				reply := map[string]any{"id": id, "nonce": req["nonce"], "implementation_sha256": inv["implementations"].(map[string]string)[id]}
				if i == 0 {
					reply["status"] = 403
					reply["audited"] = false
				} else {
					reply["status"] = 409
				}
				if i == 1 {
					switch mode {
					case "replay":
						reply["nonce"] = previous
					case "wrong-harness":
						reply["implementation_sha256"] = strings.Repeat("0", 64)
					case "private":
						reply["log"] = "private-customer-data"
					case "error":
						delete(reply, "status")
						reply["failure"] = "error"
					}
				}
				if err := send(w, encode(t, reply)); err != nil {
					t.Fatal(err)
				}
				previous = req["nonce"]
			}
			raw, readErr := line(out, 64<<10)
			err := <-done
			if mode != "complete" && mode != "timeout" && mode != "error" {
				if err == nil || readErr == nil {
					t.Fatal("invalid stream accepted")
				}
				return
			}
			if err != nil || readErr != nil {
				t.Fatal(err, readErr)
			}
			sign := func(raw []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))) }
			review, err := report.ReviewRoutes(policy, raw, sign(raw), pin, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if mode == "timeout" {
				if review.Missing != 1 || review.Checks[0].State != "timeout" {
					t.Fatal("timeout failed")
				}
				return
			}
			if review.Checks[0].State != "audit-review" || review.Checks[0].Implementation != strings.Repeat("a", 64) || review.Missing != 0 {
				t.Fatal("audit or attribution missing")
			}
			if mode == "error" {
				if review.Checks[1].State != "error" || review.Matched != 0 {
					t.Fatal("incorrect error decision")
				}
			} else if review.Matched != 1 || review.Checks[1].State != "matched" {
				t.Fatal("operation missing")
			}
			altered := bytes.Replace(raw, bytes.Repeat([]byte("a"), 64), bytes.Repeat([]byte("b"), 64), 1)
			if _, err := report.ReviewRoutes(policy, altered, sign(altered), pin, time.Now()); err == nil {
				t.Fatal("substituted implementation")
			}
		})
	}
}

func TestRouteCIScope(t *testing.T) {
	for _, key := range []string{"application", "schema", "revision_sha256", "implementations", "extra", "pin", "observer", "legacy", "long", "empty"} {
		p, inv, _ := fixture(t)
		switch key {
		case "observer":
			p["observer_pem"] = "invalid"
		case "legacy":
			p["schema"] = "krino.routes/v1"
			delete(p, "implementations")
		case "long":
			inv["extra"] = strings.Repeat("x", 16<<10)
		case "empty":
			inv["implementations"] = map[string]string{}
		case "pin":
		default:
			inv[key] = strings.Repeat("4", 64)
		}
		_, pin, start := setup(t, p, inv)
		if key == "pin" {
			pin = strings.Repeat("0", 64)
		}
		var out bytes.Buffer
		err := record(t.Context(), pin, bytes.NewReader(start), &out)
		if err == nil || out.Len() != 0 {
			t.Fatalf("admitted invalid %s", key)
		}
	}
}
