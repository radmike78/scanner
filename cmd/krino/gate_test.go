package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
)

// An image whose package database could not be read reports no findings, and
// no findings passes every threshold. The gate must not treat "could not
// look" as "looked and found nothing".
func TestAGapFailsTheGateEvenWithNoFindings(t *testing.T) {
	bundle := writeBundle(t, `{"graph":{"assets":[{
		"id":"container_image:sha256:abc","kind":"container_image",
		"source":{"collector":"registry"},
		"collected_at":"2026-11-30T00:00:00Z",
		"gaps":["this image uses an rpm database, which this collector cannot read yet"]}]}}`)

	quiet(t)
	err := run([]string{"triage", "--bundle", bundle, "--format", "json", "--fail-on", "act_now"})
	if err == nil {
		t.Fatalf("an image with an unread rpm database passed the gate")
	}
	for _, want := range []string{"rpm database", "--allow-gaps"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
}

func TestAllowGapsIsADeliberateOverride(t *testing.T) {
	bundle := writeBundle(t, `{"graph":{"assets":[{
		"id":"container_image:sha256:abc","kind":"container_image",
		"source":{"collector":"registry"},
		"collected_at":"2026-11-30T00:00:00Z",
		"gaps":["no package database was found in this image"]}]}}`)

	quiet(t)
	if err := run([]string{"triage", "--bundle", bundle, "--format", "json", "--fail-on", "act_now", "--allow-gaps"}); err != nil {
		t.Fatalf("--allow-gaps should let the gate pass: %v", err)
	}
}

// Without --fail-on there is no gate, so a gap is reported but not fatal.
func TestAGapIsNotAnErrorWhenNoGateWasAskedFor(t *testing.T) {
	bundle := writeBundle(t, `{"graph":{"assets":[{
		"id":"container_image:sha256:abc","kind":"container_image",
		"source":{"collector":"registry"},
		"collected_at":"2026-11-30T00:00:00Z",
		"gaps":["no package database was found in this image"]}]}}`)

	quiet(t)
	if err := run([]string{"triage", "--bundle", bundle, "--format", "json"}); err != nil {
		t.Fatalf("triage without a gate should not fail on a gap: %v", err)
	}
}

func TestACompleteInventoryStillPasses(t *testing.T) {
	if err := gapGate([]asset.Asset{{ID: "a"}, {ID: "b"}}); err != nil {
		t.Fatalf("no gaps, no error: %v", err)
	}
	if err := gapGate([]asset.Asset{{ID: "a", Partial: true}}); err == nil {
		t.Fatalf("a partial inventory with no recorded gap must still fail the gate")
	}
}

func writeBundle(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// quiet sends the report the command prints to /dev/null for the test.
func quiet(t *testing.T) {
	t.Helper()
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = devnull
	t.Cleanup(func() { os.Stdout = stdout; devnull.Close() })
}
