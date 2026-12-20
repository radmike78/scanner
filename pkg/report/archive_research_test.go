package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

func TestSavedArchiveResearch(t *testing.T) {
	now := time.Now().UTC()
	idx, e := signedScoped(t, now, testScopedGH, testScopedOSV)
	if e != nil {
		t.Fatal(e)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	pkg := asset.Package{Type: "npm", Name: "@acme/parser", Version: "1.2.3"}
	a := &asset.Asset{ID: digest, Kind: asset.KindContainerImage, Source: asset.Source{Digest: digest}, Platform: asset.Platform{OS: "linux", Architecture: "amd64"}, Packages: []asset.Package{pkg, pkg, {Type: "npm", Name: "parser", Version: "1.2.3"}, {Type: "rpm", Name: pkg.Name, Version: pkg.Version}}}
	b, e := InventorySnapshot(a, "sha256:"+strings.Repeat("b", 64), "linux/amd64", "demo", now)
	if e != nil {
		t.Fatal(e)
	}
	p, e := ReadPortfolio(bytes.NewReader(b), false, "")
	if e != nil {
		t.Fatal(e)
	}
	rows, e := idx.ArchiveMatches(p, now)
	if e != nil || len(rows) != 1 || rows[0].Advisory != testScopedID || rows[0].Assessment.Boundary != "1.2.4" || len(p.Findings) != 0 {
		t.Fatal(e, rows)
	}
	if _, e = idx.ArchiveMatches(p, idx.Expires); e == nil {
		t.Fatal("expired research")
	}
	p.Inventories[0].Packages[0].Name = "other"
	if _, e = idx.ArchiveMatches(p, now); e == nil {
		t.Fatal("changed inventory")
	}
}
