package automation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/child"
	"github.com/radmike78/scanner/internal/fileguard"
)

// This policy is fixed by Krino, outside the installation role. No lab
// receipt conveys production approval or full vulnerability coverage.
const (
	suite         = "51f1cd9c8ee035865643e18af573dade96cc24db703f9f1c432febeb61bb94d7"
	original      = "ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56"
	candidate     = "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f"
	oldBundle     = "1605d0d39c5e25d67e7838da6a17dcf2e8c6cfa79030e8fb0318e35f5495493c"
	newBundle     = "bb92c6ac31c92f4f553bffd6bf093db02c858c23e111b0b4df9bafa3fdbe00d1"
	healthyConfig = "b342fc286d0216cc212e0d7ba234894e2e7283ddf14f959adf0fe7fd5924308a"
)

type labPermit struct {
	Schema    string    `json:"schema"`
	Inventory string    `json:"inventory_sha256"`
	Nonce     string    `json:"nonce"`
	Issued    time.Time `json:"issued_at"`
	Expires   time.Time `json:"expires_at"`
	Scenario  string    `json:"scenario"`
}

type phaseEvent struct {
	Phase    string `json:"phase"`
	Wheel    string `json:"wheel"`
	Duration int64  `json:"duration_ns"`
}

type probe struct {
	Version      string   `json:"version"`
	PEM          string   `json:"pem_sha256"`
	Config       string   `json:"configuration"`
	Advisories   []string `json:"advisories"`
	Dependencies bool     `json:"dependencies"`
	Service      bool     `json:"service"`
	API          bool     `json:"api"`
	Latency      int64    `json:"median_ns"`
}

type observations struct {
	Request string       `json:"request"`
	Suite   string       `json:"suite"`
	Probes  []probe      `json:"probes"`
	Events  []phaseEvent `json:"events"`
}

type Rehearsal struct {
	Run        observations `json:"observations"`
	Image      string       `json:"image_id"`
	Started    time.Time    `json:"started_at"`
	Finished   time.Time    `json:"finished_at"`
	State      string       `json:"state"`
	Failed     []string     `json:"failed_checks"`
	Production bool         `json:"production_authorized"`
}

func assess(r observations, id string) []string {
	if r.Suite != suite || r.Request != id || !hash.MatchString(id) || len(r.Probes) != 3 || len(r.Events) != 3 {
		return []string{"missing or substituted run evidence"}
	}
	var issues []string
	for n, phase := range []string{"baseline", "candidate", "recovery"} {
		e, p := r.Events[n], r.Probes[n]
		wheel, v, bundle := original, "2024.6.2", oldBundle
		ids := []string{"CVE-2024-39689", "CVE-2026-144304"}
		if n == 1 {
			wheel, v, bundle = candidate, "2026.11.20", newBundle
			ids = []string{}
		}
		check := func(ok bool, kind string) {
			if !ok {
				issues = append(issues, phase+" "+kind)
			}
		}
		check(e.Phase == phase && e.Wheel == wheel && e.Duration > 0 && e.Duration <= int64(30*time.Second), "installation")
		check(p.Version == v && p.PEM == bundle, "artifact identity")
		check(p.Advisories != nil && slices.Equal(p.Advisories, ids), "withdrawn roots and unexpected advisories")
		check(p.Dependencies, "dependencies")
		check(p.Service, "service health")
		check(p.API, "CA bundle API")
		check(p.Config == healthyConfig, "configuration")
		check(p.Latency > 0 && p.Latency <= int64(time.Second), "latency")
	}
	base := r.Probes[0].Latency
	if base > 0 && base <= int64(time.Second) && r.Probes[1].Latency > base*3+int64(5*time.Millisecond) {
		issues = append(issues, "performance regression")
	}
	return issues
}

type labWorker func(context.Context, string, []byte) ([]byte, error)

func runIsolated(ctx context.Context, image string, input []byte) ([]byte, error) {
	if os.Geteuid() == 0 || !hash.MatchString(image) {
		return nil, denied
	}
	args := []string{"--remote=false", "run", "--pull=never", "--rm", "-i",
		"--network=none", "--http-proxy=false", "--image-volume=ignore", "--read-only", "--read-only-tmpfs=false",
		"--ipc=private", "--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=8m,mode=1777",
		"--security-opt=no-new-privileges", "--cap-drop=all", "--user=65534:65534", "--pids-limit=64", "--memory=512m",
		"--cpus=1", "--timeout=48", "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=128m", "--env=HOME=/tmp", "--workdir=/tmp",
		"--entrypoint=/usr/local/bin/python", image, "-IB", "/opt/lab/exercise.py"}
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME"), "XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR")}
	return child.Exchange(ctx, "/usr/bin/podman", args, env, input)
}

func Rehearse(ctx context.Context, path string) (Rehearsal, error) {
	return rehearse(ctx, path, runIsolated)
}

func rehearse(ctx context.Context, path string, worker labWorker) (r Rehearsal, err error) {
	root, err := fileguard.LocalRoot(path, true)
	if err != nil {
		return r, denied
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	var inv inventory
	var a labPermit
	cfg, err := read(root, "inventory.json", 4096)
	if err != nil || json.Unmarshal(cfg, &inv, json.RejectUnknownMembers(true)) != nil || inv.Target != "certifi-rehearsal" || inv.Provider != "ansible-runner" || !ident.MatchString(inv.Tenant) || !hash.MatchString(inv.Image) || !hash.MatchString(inv.Authority) {
		return r, denied
	}
	key, err := hex.DecodeString(inv.Authority)
	if err != nil {
		return r, denied
	}
	raw, err := read(root, "rehearsal.json", 4096)
	if err != nil {
		return r, denied
	}
	sig, err := read(root, "rehearsal.sig", 64)
	now := time.Now().UTC()
	if err != nil || !ed25519.Verify(key, raw, sig) || json.Unmarshal(raw, &a, json.RejectUnknownMembers(true)) != nil ||
		a.Schema != "krino.certifi-rehearsal/v1" || a.Inventory != digest(cfg) || !hash.MatchString(a.Nonce) ||
		a.Issued.After(now) || a.Expires.Sub(a.Issued) > 15*time.Minute || !now.Add(time.Minute).Before(a.Expires) ||
		(a.Scenario != "upgrade" && a.Scenario != "health-failure") {
		return r, denied
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	if err = reserve(root, a.Nonce+".reserved", raw); err != nil {
		return r, err
	}
	id := digest(raw)
	r = Rehearsal{Started: time.Now().UTC(), State: "blocked", Image: inv.Image, Failed: []string{"worker or evidence unavailable"}}
	checkCtx, cancel := context.WithTimeout(ctx, 52*time.Second)
	defer cancel()
	input, err := json.Marshal(map[string]any{"request": id, "fault": a.Scenario == "health-failure"})
	if err == nil && r.Started.Add(55*time.Second).Before(a.Expires) && !r.Started.Before(a.Issued) {
		data, runErr := worker(checkCtx, inv.Image, input)
		var result observations
		if runErr == nil && len(data) <= 4096 && json.Unmarshal(bytes.TrimSpace(data), &result, json.RejectUnknownMembers(true)) == nil && result.Request == id && result.Suite == suite {
			r.Run = result
			r.Failed = assess(result, id)
			if a.Scenario == "health-failure" && len(r.Failed) == 0 {
				r.Failed = []string{"failure injection not observed"}
			}
		}
	}
	r.Finished = time.Now().UTC()
	if checkCtx.Err() != nil || r.Finished.Before(r.Started) || !r.Finished.Before(a.Expires) {
		r.Failed = append(r.Failed, "cancelled, timed out or expired")
	}
	if len(r.Failed) == 0 {
		r.State = "lab_checks_passed"
	}
	encoded, err := json.Marshal(r)
	if err != nil || reserve(root, a.Nonce+".result", encoded) != nil {
		return Rehearsal{}, failed
	}
	if r.State != "lab_checks_passed" {
		return r, errors.Join(errors.New("lab rehearsal blocked"), checkCtx.Err())
	}
	return r, nil
}
