package automation

import (
	"bytes"
	"compress/gzip"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLayerVerification(t *testing.T) {
	data := bytes.Repeat([]byte("bounded offline content"), 1000)
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw := compressed.Bytes()
	good := "sha256:" + digest(raw)
	diff := "sha256:" + digest(data)
	check := func(name string, payload []byte, pin, id string, size, limit int64, ok bool) {
		t.Helper()
		left := limit
		err := hashLayer(bytes.NewReader(payload), trialDescriptor{Digest: pin, Size: size}, id, &left)
		if (err == nil) != ok || ok && left != 0 || !ok && left != limit {
			t.Errorf("%s: unexpected error or budget, %v %d", name, err, left)
		}
	}
	n, budget := int64(len(raw)), int64(len(data))
	check("exact", raw, good, diff, n, budget, true)
	check("compressed digest", raw, diff, diff, n, budget, false)
	check("expanded digest", raw, good, good, n, budget, false)
	check("declared size", raw, good, diff, n-1, budget, false)
	check("exhausted", raw, good, diff, n, budget-1, false)
	for _, b := range [][]byte{raw[:n-1], bytes.Join([][]byte{raw, raw}, nil), bytes.Join([][]byte{raw, {0}}, nil)} {
		check("bad stream", b, "sha256:"+digest(b), diff, int64(len(b)), budget*2, false)
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	name := filepath.Join(dir, digest(raw))
	if err := os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	layer := trialDescriptor{Digest: good, Size: n}
	left := 2*budget - 1
	if verifyLayer(root, layer, diff, &left) != nil || verifyLayer(root, layer, diff, &left) == nil {
		t.Fatal("aggregate expansion budget")
	}
	if err := os.Link(name, name+".link"); err != nil {
		t.Fatal(err)
	}
	left = budget
	if verifyLayer(root, layer, diff, &left) == nil {
		t.Fatal("hard link")
	}
}

func TestRecomputeDependencyChanges(t *testing.T) {
	a := inventoryKey{"deb:passwd", "1", "license"}
	b := inventoryKey{"deb:passwd", "2", "license"}
	dep := inventoryKey{"python:lib", "3", "other"}
	before := trialInventory{a: 1, dep: 2}
	after := trialInventory{b: 1, dep: 2}
	delta := map[string][]string{"deb:passwd": {"1", "2"}}
	if !approvedDelta(before, after, delta) {
		t.Fatal("valid targeted change")
	}
	for _, bad := range []trialInventory{nil, before, {b: 1}, {b: 1, dep: 1}, {b: 2, dep: 2}, {{b.Package, b.Version, "modified"}: 1, dep: 2}} {
		if approvedDelta(before, bad, delta) {
			t.Fatal("unapproved change")
		}
	}
	more := maps.Clone(delta)
	more["deb:missing"] = []string{"1", "2"}
	if approvedDelta(before, after, more) {
		t.Fatal("absent target")
	}
}

func TestRejectInvalidManifest(t *testing.T) {
	h := strings.Repeat("b", 64)
	s := imageStage{ImageID: h, Bytes: 80}
	m := trialManifest{Version: 2, Media: "application/vnd.oci.image.manifest.v1+json",
		Config: trialDescriptor{Digest: "sha256:" + h, Size: 12, Media: "application/vnd.oci.image.config.v1+json"},
		Layers: []trialDescriptor{{Media: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: "sha256:" + h, Size: 80}}}
	if !m.matches(s) {
		t.Fatal("valid manifest")
	}
	for _, bad := range []string{"sha256:../object", "sha256:" + strings.ToUpper(h), "sha512:" + h} {
		m.Layers[0].Digest = bad
		if m.matches(s) {
			t.Fatal("invalid descriptor")
		}
	}
}
