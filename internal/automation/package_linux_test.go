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
	cfg := put("inventory.json", encode(inventory{"test", "sandbox", image, "ansible-runner", hex.EncodeToString(owner)}))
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
	snap := put("snapshot.json", []byte(fmt.Sprintf(`{"schema":"krino.snapshot/v1","captured_at":%q,"assets":[{"id":"sandbox","kind":"host","application":"data","maintenance":{"owner":"ops","window_start":%q,"window_end":%q,"restart":"none","rollback_ref":"restore-original","redundant":true},"expected":["inventory"],"runs":[{"engine":"inventory","version":"1","feed":"fixture","status":"complete","observations":[{"advisory":"DEMO-DATA","component":"krino-example","installed":"1.0","disposition":"affected","proposal":"krino-example=1.1","package_scope":%s,"context":{"advisory_evidence":{"observed_at":%q,"evidence_ref":"LAB-1","fix_path":"upgrade"}}}]}]}]}`, at(-time.Minute), at(time.Hour), at(2*time.Hour), encode(plan.Scope), at(-2*time.Minute))))
	put("snapshot.sig", ed25519.Sign(producer, snap))
	policy := put("coverage.json", []byte(fmt.Sprintf(`{"schema":"krino.coverage/v1","producer_key_sha256":%q,"valid_from":%q,"expires_at":%q,"max_age_seconds":3600,"assets":[{"id":"sandbox","kind":"host","application":"data","engines":[{"engine":"inventory","version":"1","feed":"fixture"}]}]}`, digest(der), at(-time.Hour), at(time.Hour))))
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
	a := permit{&plan, "krino.package-lab/v1", digest(cfg), digest(snap), digest(policy), strings.Repeat("b", 64), now, now.Add(5 * time.Minute), "krino-example", "1.0", "1.1"}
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
				o := observation{r.Request, []string{"catalog", "baseline", "resolution", "candidate", "recovery"}, "package_rehearsed"}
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
