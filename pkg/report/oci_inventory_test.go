package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

func TestInventoryCoverageIntegrity(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	a := &asset.Asset{ID: id, Kind: asset.KindContainerImage, Source: asset.Source{Digest: id}, Platform: asset.Platform{OS: "linux", Architecture: "amd64"}, Name: "secret-name"}
	encode := func() ([]byte, PackageInventory) {
		t.Helper()
		data, err := InventorySnapshot(a, "sha256:"+strings.Repeat("b", 64), "linux/amd64", "example", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		p, err := ReadPortfolio(bytes.NewReader(data), false, "example")
		if err != nil || len(p.Inventories) != 1 || bytes.Contains(data, []byte("secret-name")) || bytes.Count(data, []byte("unavailable")) != 4 {
			t.Fatal(err)
		}
		return data, p.Inventories[0]
	}
	if _, inv := encode(); inv.Gaps == 0 {
		t.Fatal("empty inventory silently accepted")
	}
	a.Packages = []asset.Package{{Type: "python", Name: "test-wheel", Version: "2"}, {Type: "deb", Name: "test-deb", Version: "1"}}
	data, inv := encode()
	if inv.Packages[0].Name != "test-deb" {
		t.Fatal("unstable order")
	}
	for _, bad := range [][]byte{bytes.Replace(data, []byte("test-wheel"), []byte("other"), 1), bytes.Replace(data, []byte("unavailable"), []byte("complete"), 1)} {
		if _, err := ReadPortfolio(bytes.NewReader(bad), false, ""); err == nil {
			t.Fatal("accepted modified inventory or coverage")
		}
	}
}
