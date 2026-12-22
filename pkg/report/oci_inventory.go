package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

// PackageInventory is a reduced view of one local inventory. Nothing here
// establishes scanner execution. Origin comes from the authenticated job.
type PackageInventory struct {
	Manifest string     `json:"manifest"`
	Platform string     `json:"platform"`
	Config   string     `json:"config_digest"`
	Packages []Software `json:"packages"`
	Digest   string     `json:"packages_sha256"`
	Gaps     int        `json:"gaps"`
}

type Software struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (inv PackageInventory) packageDigest() string {
	b, err := json.Marshal(inv.Packages, json.Deterministic(true))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (inv PackageInventory) valid(a workload) bool {
	if a.Kind != "oci_image" || inv.Manifest != a.ID || !strings.HasPrefix(a.ID, "sha256:") || !imageHash(strings.TrimPrefix(a.ID, "sha256:")) ||
		!strings.HasPrefix(inv.Config, "sha256:") || !imageHash(strings.TrimPrefix(inv.Config, "sha256:")) ||
		!imagePlatform.MatchString(inv.Platform) || inv.Gaps < 0 || (len(inv.Packages) == 0 && inv.Gaps == 0) || len(inv.Packages) > 2000 ||
		!imageHash(inv.Digest) || inv.Digest != inv.packageDigest() || !slices.Equal(a.Expected, []string{"krino", "trivy", "grype", "clair"}) {
		return false
	}
	for _, r := range a.Runs {
		if r.Status != "unavailable" {
			return false
		}
	}
	for _, pkg := range inv.Packages {
		if !label(pkg.Name) || !label(pkg.Version) || !slices.Contains([]string{"deb", "rpm", "apk", "python", "npm", "golang", "java"}, pkg.Type) {
			return false
		}
	}
	return true
}

// InventorySnapshot retains package coordinates, never raw paths, environment,
// labels, file contents, commands, binary symbol tables or parser diagnostics.
func InventorySnapshot(a *asset.Asset, config, platform, app string, at time.Time) ([]byte, error) {
	if a == nil || len(a.Packages) > 2000 || a.Kind != asset.KindContainerImage || a.ID != a.Source.Digest || a.Platform.OS != "linux" ||
		(platform != "linux/"+a.Platform.Architecture && !(platform == "linux/arm64/v8" && a.Platform.Architecture == "arm64")) {
		return nil, invalidPractice
	}
	inv := PackageInventory{Manifest: a.ID, Platform: platform, Config: config, Packages: []Software{}, Gaps: len(a.Gaps)}
	if a.Partial || len(a.Packages) == 0 {
		inv.Gaps = max(1, inv.Gaps)
	}
	for _, pkg := range a.Packages {
		inv.Packages = append(inv.Packages, Software{pkg.Type, pkg.Name, pkg.Version})
	}
	slices.SortFunc(inv.Packages, func(a, b Software) int {
		if a.Type != b.Type {
			return strings.Compare(a.Type, b.Type)
		}
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.Version, b.Version)
	})
	inv.Digest = inv.packageDigest()
	c := &Configuration{Architecture: a.Platform.Architecture, Values: map[string]string{"linux_image": "true", "default_root": imageUser(a.User)}}
	w := workload{ID: a.ID, App: app, Kind: "oci_image", Configuration: c, Inventory: &inv, Expected: []string{"krino", "trivy", "grype", "clair"}}
	for _, name := range w.Expected {
		w.Runs = append(w.Runs, run{Engine: name, Status: "unavailable"})
	}
	return encodeEnriched(&snapshot{Schema: "krino.snapshot/v1", Captured: at, Assets: []workload{w}})
}
