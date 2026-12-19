package automation

import (
	"archive/tar"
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
		err := hashLayer(bytes.NewReader(payload), trialDescriptor{Digest: pin, Size: size}, id, &left, nil)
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
	if verifyLayer(root, layer, diff, &left, nil) != nil || verifyLayer(root, layer, diff, &left, nil) == nil {
		t.Fatal("aggregate expansion budget")
	}
	if err := os.Link(name, name+".link"); err != nil {
		t.Fatal(err)
	}
	left = budget
	if verifyLayer(root, layer, diff, &left, nil) == nil {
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

func TestAuthorizedApplicationLayer(t *testing.T) {
	app := applicationLayer{pin: digest([]byte("authorized")), profile: "v1"}
	for _, variant := range []string{"valid", "substituted", "bad profile", "duplicate", "writable", "link", "traversal", "hidden data", "missing"} {
		t.Run(variant, func(t *testing.T) {
			var in bytes.Buffer
			tw := tar.NewWriter(&in)
			add := func(name, value string, mode int64, kind byte) {
				h := tar.Header{Name: name, Size: int64(len(value)), Mode: mode, Typeflag: kind}
				if err := tw.WriteHeader(&h); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte(value)); err != nil {
					t.Fatal(err)
				}
			}
			const probe = "opt/krino/probe"
			switch variant {
			case "substituted":
				add(probe, "altered", 0555, tar.TypeReg)
			case "writable":
				add(probe, "authorized", 0777, tar.TypeReg)
			case "link":
				add(probe, "", 0555, tar.TypeSymlink)
			case "missing":
			default:
				add(probe, "authorized", 0555, tar.TypeReg)
			}
			if variant == "traversal" {
				add("else/../other", "extra", 0444, tar.TypeReg)
			}
			if variant == "duplicate" {
				add("./"+probe, "authorized", 0555, tar.TypeReg)
			}
			profile := "v1"
			if variant == "bad profile" {
				profile = "broken"
			}
			add("opt/krino/profile", profile, 0444, tar.TypeReg)
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if variant == "hidden data" {
				in.WriteByte(2)
			}
			if (app.verify(&in) == nil) != (variant == "valid") {
				t.Fatal("incorrect application verdict")
			}
		})
	}
}

func TestLockedWheel(t *testing.T) {
	h := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pins := map[string]string{"charset_normalizer-3.4.2-py3-none-any.whl": h}
	inv := trialInventory{{"python:charset-normalizer", "3.4.2", "license"}: 1}
	line := "charset-normalizer==3.4.2 --hash=sha256:" + h + "\n"
	if lockedPackages([]byte(line), pins, inv)["charset-normalizer"] != "3.4.2" {
		t.Fatal("missing transitive dependency")
	}
	for _, bad := range []string{"", line + line, line + "\n", line[:len(line)-2] + "0\n", "--index-url=untrusted\n" + line} {
		if lockedPackages([]byte(bad), pins, inv) != nil {
			t.Fatal("accepted altered lock")
		}
	}
	if lockedPackages([]byte(line), nil, inv) != nil || lockedPackages([]byte(line), pins, nil) != nil {
		t.Fatal("accepted missing evidence")
	}
}

func TestTwoPartTransitiveLock(t *testing.T) {
	// idna is locked as 3.10, not 3.10.0. Do not normalize or prefix-match.
	h := "946d195a0d259cbba61165e88e65941f16e9b36ea6ddb97f00452bae8b1287d3"
	pins := map[string]string{"idna-3.10-py3-none-any.whl": h}
	inv := trialInventory{{"python:idna", "3.10", "license"}: 1}
	lock := []byte("idna==3.10 --hash=sha256:" + h + "\n")
	if lockedPackages(lock, pins, inv)["idna"] != "3.10" {
		t.Fatal("two-part transitive rejected")
	}
	inv = trialInventory{{"python:idna", "3.10.0", "license"}: 1}
	if lockedPackages(lock, pins, inv) != nil {
		t.Fatal("accepted a different installed release")
	}
}
