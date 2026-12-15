package automation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func proof(id string) observations {
	before := probe{"2024.6.2", oldBundle, healthyConfig, []string{"CVE-2024-39689", "CVE-2026-144304"}, true, true, true, 10000}
	after := probe{"2026.11.20", newBundle, healthyConfig, []string{}, true, true, true, 10000}
	return observations{id, suite, []probe{before, after, before}, []phaseEvent{{"baseline", original, 1}, {"candidate", candidate, 1}, {"recovery", original, 1}}}
}

func TestRequiredChecks(t *testing.T) {
	id := strings.Repeat("c", 64)
	if len(assess(proof(id), id)) != 0 {
		t.Fatal("reference")
	}
	for n, change := range []func(*observations){
		func(r *observations) { r.Probes = nil }, func(r *observations) { r.Suite = "unapproved" },
		func(r *observations) { r.Probes[1].PEM = oldBundle }, func(r *observations) { r.Probes[1].Service = false },
		func(r *observations) { r.Probes[1].API = false }, func(r *observations) { r.Probes[1].Dependencies = false },
		func(r *observations) { r.Probes[1].Advisories = nil }, func(r *observations) { r.Probes[1].Advisories = []string{"unexpected"} },
		func(r *observations) { r.Probes[1].Config = "" }, func(r *observations) { r.Probes[1].Latency = 999999999 },
		func(r *observations) { r.Probes[2].Version = "unknown" }, func(r *observations) { r.Events[1].Wheel = original },
		func(r *observations) { r.Events[1].Duration = 0 }, func(r *observations) { r.Request = "wrong" },
	} {
		r := proof(id)
		change(&r)
		if len(assess(r, id)) == 0 {
			t.Fatal("accepted", n)
		}
	}
}

func labGrant(t *testing.T, image, scenario string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	put := func(n string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := json.Marshal(inventory{"test", "certifi-rehearsal", image, "ansible-runner", hex.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a := labPermit{"krino.certifi-rehearsal/v1", digest(cfg), digest(pub), now, now.Add(5 * time.Minute), scenario}
	if scenario == "expired" {
		a.Scenario = "upgrade"
		a.Expires = now
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	put("inventory.json", cfg)
	put("rehearsal.json", raw)
	put("rehearsal.sig", ed25519.Sign(key, raw))
	return dir, digest(raw)
}

func TestLabScope(t *testing.T) {
	for _, name := range []string{"upgrade", "expired", "production", "health-failure", "cancel", "worker-error"} {
		t.Run(name, func(t *testing.T) {
			scenario := name
			if name == "cancel" || name == "worker-error" {
				scenario = "upgrade"
			}
			dir, id := labGrant(t, strings.Repeat("d", 64), scenario)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			f := func(context.Context, string, []byte) ([]byte, error) {
				calls++
				if name == "cancel" {
					cancel()
				}
				if name == "worker-error" {
					return nil, errors.New("failed")
				}
				return json.Marshal(proof(id))
			}
			r, err := rehearse(ctx, dir, f)
			if (err == nil) != (name == "upgrade") || r.Production {
				t.Fatal(name, r, err)
			}
			if _, err = rehearse(t.Context(), dir, f); err == nil || calls > 1 || (name == "expired" || name == "production") && calls != 0 {
				t.Fatal("unsafe dispatch")
			}
		})
	}
}

// Explicit opt-in only. Ephemeral fixture signatures authorize one specific
// local disposable image. They carry no operator or release authority.
func TestRootlessCertifiRehearsal(t *testing.T) {
	image := os.Getenv("KRINO_DISPOSABLE_CERTIFI_IMAGE")
	if image == "" {
		t.Skip("requires the pinned disposable Podman image")
	}
	for _, scenario := range []string{"upgrade", "health-failure"} {
		t.Run(scenario, func(t *testing.T) {
			dir, _ := labGrant(t, image, scenario)
			r, err := Rehearse(t.Context(), dir)
			if len(r.Run.Probes) != 3 || r.Production {
				t.Fatal("missing lab evidence", err)
			}
			t.Logf("scenario=%s state=%s baseline=%s candidate=%s recovery=%s checks_blocked=%d", scenario, r.State, r.Run.Probes[0].Version, r.Run.Probes[1].Version, r.Run.Probes[2].Version, len(r.Failed))
			if scenario == "upgrade" {
				if err != nil || r.State != "lab_checks_passed" {
					t.Fatal(err, r.Failed)
				}
			} else if err == nil || r.State != "blocked" || !slices.Equal(r.Failed, []string{"candidate service health", "candidate configuration"}) {
				t.Fatal("expected controlled rejection", r.Failed)
			}
			if _, err := Rehearse(t.Context(), dir); err == nil {
				t.Fatal("replay")
			}
		})
	}
}

func TestLabPortfolio(t *testing.T) {
	ref := proof(strings.Repeat("d", 64))
	data, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Inspect(data)
	if err != nil || r.State != "unverified_replay" || r.Production {
		t.Fatal(err)
	}
	for n, count := range []int{2, 0, 2} {
		p, err := r.Portfolio(n)
		if err != nil || len(p.Findings) != count || p.Totals.Gaps != 4 {
			t.Fatal("lost coverage", n, err)
		}
		if count != 0 && (len(p.Campaigns) != 1 || p.Campaigns[0].Security != "Urgent" || len(p.Campaigns[0].Blocks) == 0) {
			t.Fatal("unverified remediation must be held")
		}
	}
	ref.Probes[1].Service = false
	data, err = json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := Inspect(data)
	if err != nil || bad.State != "blocked" || !slices.Equal(bad.Failed, []string{"candidate service health"}) {
		t.Fatal("failed health ignored")
	}
	bad.Run.Probes[1].PEM = oldBundle
	if _, err = bad.Portfolio(1); err == nil {
		t.Fatal("substituted candidate exported")
	}
	if _, err = Inspect([]byte(`{"production_authorized":true}`)); err == nil {
		t.Fatal("verdict injection")
	}
}

func TestLabReplayProvenance(t *testing.T) {
	raw, err := json.Marshal(proof(strings.Repeat("c", 64)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Inspect(raw)
	if err != nil {
		t.Fatal(err)
	}
	reviewed := time.Date(2026, time.December, 15, 0, 0, 0, 0, time.UTC)
	for phase := range 3 {
		p, err := r.Portfolio(phase)
		if err != nil {
			t.Fatal(err)
		}
		again, err := r.Portfolio(phase)
		if err != nil || p.Digest != again.Digest || !p.Captured.Equal(reviewed) {
			t.Fatal("undated replay gained a new timestamp")
		}
		found := false
		for _, run := range p.Coverage {
			if run.Engine == "root-policy" {
				found = run.SourceHash == digest(raw) && strings.Contains(run.Feed, "execution time unknown")
			}
		}
		if !found {
			t.Fatal("missing replay provenance")
		}
		changed := r
		changed.Run.Request = strings.Repeat("b", 64)
		other, err := changed.Portfolio(phase)
		if err != nil || other.Digest == p.Digest {
			t.Fatal("substituted observations have the same identity")
		}
	}
	r.Finished = reviewed.Add(48 * time.Hour)
	p, err := r.Portfolio(0)
	if err != nil || !p.Captured.Equal(r.Finished) || !p.Findings[0].Evidence[0].Context.Advisory.Observed.Equal(reviewed) {
		t.Fatal("worker execution refreshed a pinned source")
	}
	r.Finished = reviewed.Add(-time.Second)
	if _, err = r.Portfolio(0); err == nil {
		t.Fatal("an earlier run used later guidance")
	}
}
