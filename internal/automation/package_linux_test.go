package automation

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"github.com/radmike78/scanner/pkg/report"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func packageState(t *testing.T, image, catalog, mode string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	put := func(n string, b []byte) []byte {
		if err := os.WriteFile(filepath.Join(d, n), b, 0600); err != nil {
			t.Fatal(err)
		}
		return b
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	owner, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, producer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	put("producer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	target := "sandbox"
	if mode == "guest-debian" {
		target = "deb13-lab"
	} else if mode == "guest-ubuntu" {
		target = "noble-lab"
	}
	cfg := put("inventory.json", encode(inventory{"test", target, image, "ansible-runner", hex.EncodeToString(owner)}))
	now := time.Now().UTC().Truncate(time.Second)
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	plan := packagePlan{Scope: report.PackageScope{Ecosystem: "deb", Distribution: "debian-13", Stream: "trixie", Platform: "linux/amd64"}, Restart: "none", Recovery: "restore-original", Advisories: map[string]string{"DEMO-DATA": "LAB-1"}, Repository: "lab-only", Catalog: catalog, Profile: "apt-private-root/v1"}
	if mode == "bookworm" {
		plan.Scope.Distribution, plan.Scope.Stream = "debian-12", "bookworm"
	}
	if mode == "dnf" {
		plan.Profile = "dnf-resolution/v1"
		plan.Scope = report.PackageScope{Ecosystem: "rpm", Distribution: "rhel-9", Stream: "el9-baseos", Platform: "linux/amd64"}
	}
	body := fmt.Sprintf(`{"schema":"krino.snapshot/v1","captured_at":%q,"assets":[{"id":"sandbox","kind":"host","application":"data","maintenance":{"owner":"ops","window_start":%q,"window_end":%q,"restart":"none","rollback_ref":"restore-original","redundant":true},"expected":["inventory"],"runs":[{"engine":"inventory","version":"1","feed":"fixture","status":"complete","observations":[{"advisory":"DEMO-DATA","component":"krino-example","installed":"1.0","disposition":"affected","proposal":"krino-example=1.1","package_scope":%s,"context":{"advisory_evidence":{"observed_at":%q,"evidence_ref":"LAB-1","fix_path":"upgrade"}}}]}]}]}`, at(-time.Minute), at(time.Hour), at(2*time.Hour), encode(plan.Scope), at(-2*time.Minute))
	schema, ttl := "krino.package-lab/v1", 5*time.Minute
	if strings.HasPrefix(mode, "guest") {
		schema, ttl = "krino.guest-lab/v1", 30*time.Minute
		plan.Profile, plan.Restart, plan.Repository = guestProfile, "reboot", "trixie-security"
		plan.Guest = &guestPlan{Disk: strings.Repeat("a", 64), Service: "systemd-journald.service", Dependencies: "unchanged", Fix: "vendor_backport"}
		plan.Advisories = map[string]string{"CVE-2025-12345": "DSA-1234-1"}
		body = strings.NewReplacer("none", "reboot", "DEMO-DATA", "CVE-2025-12345", "LAB-1", "DSA-1234-1", "upgrade", "vendor_backport").Replace(body)
		switch mode {
		case "guest-ubuntu":
			plan.Scope.Distribution, plan.Scope.Stream, plan.Repository = "ubuntu-24.04", "noble", "noble-security"
			plan.Guest.Disk = "8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757"
			plan.Advisories = map[string]string{"CVE-2021-31879": "USN-9811-1"}
			body = strings.NewReplacer("sandbox", target, "krino-example", "wget", "1.0", "1.21.4-1ubuntu4.5", "1.1", "1.21.4-1ubuntu4.6", "CVE-2025-12345", "CVE-2021-31879", "DSA-1234-1", "USN-9811-1", "debian-13", "ubuntu-24.04", "trixie", "noble").Replace(body)
		case "guest-debian":
			plan.Guest.Disk = "003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0"
			plan.Guest.Fix = "vendor_patch"
			plan.Advisories = map[string]string{"CVE-2026-150246": "DSA-6714-1"}
			body = strings.NewReplacer("sandbox", target, "krino-example", "passwd", "1.0", "1:4.17.4-2+deb13u1", "1.1", "1:4.17.5-0+deb13u1", "CVE-2025-12345", "CVE-2026-150246", "DSA-1234-1", "DSA-6714-1", "vendor_backport", "vendor_patch").Replace(body)
		case "guest", "guest-asset":
			plan.Guest.Fleet = &FleetLink{Job: "699f18e0-b772-4b31-bbbb-8ddc310990d1", Campaign: strings.Repeat("a", 64), Artifact: "sha256:" + strings.Repeat("d", 64), App: "data"}
			if mode == "guest-asset" {
				plan.Guest.Fleet.Artifact = "sandbox"
			}
		case "guest-target":
			body = strings.ReplaceAll(body, "sandbox", "another")
		case "guest-stream":
			plan.Scope.Stream = "bookworm"
		case "guest-deps":
			plan.Guest.Dependencies = "any"
		case "guest-service":
			plan.Guest.Service = "another.service"
		case "guest-fix":
			plan.Guest.Fix = "upgrade"
		case "guest-short":
			ttl = time.Minute * 5
		case "guest-expired":
			ttl = -time.Minute
		case "guest-old":
			schema = "krino.package-lab/v1"
		}
	}
	snap := put("snapshot.json", []byte(body))
	put("snapshot.sig", ed25519.Sign(producer, snap))
	policy := put("coverage.json", []byte(strings.ReplaceAll(fmt.Sprintf(`{"schema":"krino.coverage/v1","producer_key_sha256":%q,"valid_from":%q,"expires_at":%q,"max_age_seconds":3600,"assets":[{"id":"sandbox","kind":"host","application":"data","engines":[{"engine":"inventory","version":"1","feed":"fixture"}]}]}`, digest(der), at(-time.Hour), at(time.Hour)), "sandbox", target)))
	switch mode {
	case "advisory":
		plan.Advisories["DEMO-DATA"] = "WRONG"
	case "scope":
		plan.Scope.Stream = "other"
	case "profile":
		plan.Profile = "dnf-resolution/v1"
	case "reboot":
		plan.Restart = "reboot"
	case "rollback":
		plan.Recovery = "skip"
	case "untrusted":
		plan.Repository = "https://example.invalid"
	}
	a := permit{&plan, schema, digest(cfg), digest(snap), digest(policy), strings.Repeat("b", 64), now, now.Add(ttl), "krino-example", "1.0", "1.1"}
	if mode == "guest-debian" {
		a.Package, a.Installed, a.Candidate = "passwd", "1:4.17.4-2+deb13u1", "1:4.17.5-0+deb13u1"
	}
	if mode == "guest-ubuntu" {
		a.Package, a.Installed, a.Candidate = "wget", "1.21.4-1ubuntu4.5", "1.21.4-1ubuntu4.6"
	}
	raw := put("permit.json", encode(a))
	put("permit.sig", ed25519.Sign(key, raw))
	return d
}

func TestPackageAuthorization(t *testing.T) {
	image, pin := strings.Repeat("c", 64), strings.Repeat("d", 64)
	for _, mode := range []string{"apt", "dnf", "scope", "profile", "advisory", "reboot", "rollback", "untrusted", "missing"} {
		t.Run(mode, func(t *testing.T) {
			dir := packageState(t, image, pin, mode)
			if _, err := Check(t.Context(), dir); err == nil {
				t.Fatal("accepted transaction as preflight")
			}
			calls := 0
			mock := checkFunc(func(_ context.Context, id string, r request) (observation, error) {
				calls++
				if id != image || r.Selector == nil || r.Selector.Catalog != pin {
					t.Fatal("wrong selector")
				}
				o := observation{nil, r.Request, []string{"catalog", "baseline", "resolution", "candidate", "recovery"}, "package_rehearsed"}
				if mode == "dnf" {
					o.State = "resolution_only"
					o.Completed = o.Completed[:3]
				}
				if mode == "missing" {
					o.Completed = o.Completed[:4]
				}
				return o, nil
			})
			result, err := dispatch(t.Context(), dir, mock, true)
			if (err == nil) != (mode == "apt" || mode == "dnf") || mode == "dnf" && result.State != "resolution_only" {
				t.Fatalf("unexpected result %v %v", result, err)
			}
			if mode != "apt" && mode != "dnf" && mode != "missing" && calls != 0 {
				t.Fatal("unauthorized dispatch")
			}
			if _, err = dispatch(t.Context(), dir, mock, true); err == nil || calls > 1 {
				t.Fatal("replayed")
			}
		})
	}
	if _, err := PackageLab(t.Context(), lab(t, "")); err == nil {
		t.Fatal("preflight authorized a transaction")
	}
}

func TestRootlessPackageLab(t *testing.T) {
	image := os.Getenv("KRINO_DISPOSABLE_PACKAGE_IMAGE")
	if image == "" {
		t.Skip("requires approved rootless package environment")
	}
	d := packageState(t, image, os.Getenv("KRINO_DISPOSABLE_PACKAGE_CATALOG"), "bookworm")
	receipt, err := PackageLab(t.Context(), d)
	if err != nil || receipt.State != "package_rehearsed" || len(receipt.Checks) != 5 {
		t.Fatal("isolated package trial failed", err)
	}
	if _, err := PackageLab(t.Context(), d); err == nil {
		t.Fatal("replay")
	}
	t.Log("APT resolution, private dpkg 1.0 -> 1.1 -> 1.0, payload recovery and replay rejection passed")
}

func TestGuestAuthorization(t *testing.T) {
	for _, mode := range []string{"guest", "guest-asset", "guest-target", "guest-stream", "guest-deps", "guest-service", "guest-fix", "guest-short", "guest-expired", "guest-old", "guest-worker", "guest-health", "guest-reuse", "guest-delta", "guest-recovery"} {
		t.Run(mode, func(t *testing.T) {
			d := packageState(t, strings.Repeat("a", 64), strings.Repeat("b", 64), mode)
			calls := 0
			worker := checkFunc(func(_ context.Context, _ string, r request) (observation, error) {
				calls++
				s := r.Selector
				if s == nil || s.Fix != "vendor_backport" || s.Target != "sandbox" || s.Reference != "DSA-1234-1" || s.Profile != guestProfile {
					t.Fatal("wrong candidate")
				}
				a := guestInventory{digest([]byte("prior")), digest([]byte("others")), digest([]byte("config")), 12}
				b := a
				b.Inventory = digest([]byte("candidate"))
				c := a
				trial := &guestResult{
					Apply:    &boot{ID: "699f18e0-b772-4b31-bbbb-8ddc310990d1", Stage: "passed", Seconds: 90, Before: &a, After: &b, Transaction: digest([]byte("log"))},
					Post:     &boot{ID: "699f18e0-b772-4b31-bbbb-8ddc310990d2", Stage: "passed", Seconds: 75, Before: &b},
					Recovery: &boot{ID: "699f18e0-b772-4b31-bbbb-8ddc310990d3", Stage: "passed", Seconds: 74, Before: &c}}
				switch mode {
				case "guest-worker":
					return observation{}, failed
				case "guest-health":
					trial.Post.Stage = "health"
				case "guest-reuse":
					trial.Post.ID = trial.Apply.ID
				case "guest-delta":
					b.Others = digest(nil)
				case "guest-recovery":
					c.Configuration = digest(nil)
				case "guest":
				default:
					t.Fatal("invalid guest dispatched")
				}
				return observation{trial, r.Request, []string{"catalog", "baseline", "resolution", "candidate", "restart", "reboot", "postflight", "recovery"}, "guest_rehearsed"}, nil
			})
			r, err := dispatch(t.Context(), d, worker, true)
			if mode == "guest" && (r.Trial == nil || r.Trial.Link == nil || r.Trial.Link.Artifact != "sha256:"+strings.Repeat("d", 64) || r.Trial.Target != "sandbox") {
				t.Fatal("signed artifact link lost")
			}
			if (err == nil) != (mode == "guest") || calls == 1 && mode != "guest" && r.State != "quarantined" {
				t.Fatal(r, err)
			}
			if _, err = dispatch(t.Context(), d, worker, true); err == nil || calls > 1 {
				t.Fatal("replay")
			}
		})
	}
}

func TestGuestSources(t *testing.T) {
	for _, x := range []struct{ profile, distro, stream, manager, reference, repo string }{
		{guestProfile, "ubuntu-24.04", "noble", "deb", "USN-1234-1", "noble-security"},
		{guestProfile, "debian-13", "trixie", "deb", "DSA-1234-1", "trixie-security"},
		{rpmGuest, "almalinux-9", "el9-baseos", "rpm", "ALSA-2026:1234", "almalinux-9-baseos"},
		{rpmGuest, "rocky-9", "el9-baseos", "rpm", "RLSA-2026:1234", "rocky-9-baseos"},
		{rpmGuest, "rhel-9", "el9-baseos", "rpm", "RHSA-2026:1234", "rhel-9-baseos"},
	} {
		p := packagePlan{Profile: x.profile, Scope: report.PackageScope{Ecosystem: x.manager, Distribution: x.distro, Stream: x.stream}, Repository: x.repo}
		if !p.sourceOK(x.reference) || p.sourceOK("OTHER-1") {
			t.Fatal(x)
		}
		p.Scope.Stream = "unrelated"
		if p.sourceOK(x.reference) {
			t.Fatal(x)
		}
	}
}

// This test-only signed campaign is an authorization fixture, never scanner
// evidence. The disk, transaction and service probes run in a real VM.
func TestApprovedGuestPodman(t *testing.T) {
	image := os.Getenv("KRINO_GUEST_TEST_IMAGE")
	if image == "" {
		t.Skip("requires the pinned public guest lab")
	}
	mode := os.Getenv("KRINO_GUEST_TEST_MODE")
	if mode != "guest-debian" && mode != "guest-ubuntu" {
		t.Fatal("unapproved guest")
	}
	d := packageState(t, image, os.Getenv("KRINO_GUEST_TEST_CATALOG"), mode)
	r, err := PackageLab(t.Context(), d)
	if err != nil || r.State != "guest_rehearsed" || !r.Guest.consistent() {
		t.Fatalf("guest trial failed (%v), state %q, completed %v", err, r.State, r.Checks)
	}
	g := r.Guest
	for _, phase := range []*boot{g.Apply, g.Post, g.Recovery} {
		if phase.ApplicationMS <= 0 || phase.ApplicationMS > 20000 {
			t.Fatal("missing application observation")
		}
	}
	if g.Apply.CandidateMS <= 0 || g.Apply.CandidateMS > 20000 {
		t.Fatal("missing candidate observation")
	}
	if _, err = PackageLab(t.Context(), d); err == nil {
		t.Fatal("permit replay")
	}
	t.Logf("%s offline APT transaction, journal restart, SQLite HTTP contract, reboot, recovery and replay rejection passed. Boot durations %d/%d/%d seconds. No CVE closure.", mode, g.Apply.Seconds, g.Post.Seconds, g.Recovery.Seconds)
}

func TestDebianGuestPermit(t *testing.T) {
	d := packageState(t, strings.Repeat("a", 64), strings.Repeat("b", 64), "guest-debian")
	reached := false
	r, err := dispatch(t.Context(), d, checkFunc(func(_ context.Context, _ string, order request) (observation, error) {
		reached = order.Selector != nil && order.Selector.Target == "deb13-lab" && order.Package == "passwd" && order.Candidate == "1:4.17.5-0+deb13u1"
		return observation{}, context.Canceled
	}), true)
	if !reached || err == nil || r.State != "quarantined" {
		t.Fatal("failed guest reservation or lost quarantine", r.State, err)
	}
}

func TestUbuntuGuestPermit(t *testing.T) {
	d := packageState(t, strings.Repeat("a", 64), strings.Repeat("b", 64), "guest-ubuntu")
	r, err := dispatch(t.Context(), d, checkFunc(func(_ context.Context, _ string, order request) (observation, error) {
		if order.Selector == nil || order.Selector.Target != "noble-lab" || order.Package != "wget" || order.Candidate != "1.21.4-1ubuntu4.6" {
			t.Fatal("wrong USN target")
		}
		return observation{}, context.Canceled
	}), true)
	if err == nil || r.State != "quarantined" {
		t.Fatal("failed guest reservation or lost quarantine", r.State, err)
	}
}
