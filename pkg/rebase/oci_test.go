package rebase

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"slices"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
)

type member struct {
	name string
	data []byte
}

func pack(t *testing.T, files ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0644, Size: int64(len(f.data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func encoded(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v, json.Deterministic(true))
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func sampleImage(t *testing.T, runtime map[string]any, layers ...[]byte) ([]byte, string) {
	t.Helper()
	m := manifest{Schema: 2, Media: "application/vnd.oci.image.manifest.v1+json"}
	var files []member
	var diffs []string
	for i, layer := range layers {
		diffs = append(diffs, "sha256:"+sum(layer))
		media := "layer.v1.tar"
		if i%2 == 1 {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			if _, e := z.Write(layer); e != nil {
				t.Fatal(e)
			}
			if e := z.Close(); e != nil {
				t.Fatal(e)
			}
			layer = b.Bytes()
			media += "+gzip"
		}
		d := describe(media, layer)
		m.Layers = append(m.Layers, d)
		files = append(files, member{d.name(), layer})
	}
	cfg := encoded(t, map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": diffs}, "config": runtime, "history": []map[string]string{{"created_by": "old build instruction"}}})
	m.Config = describe("config.v1+json", cfg)
	mbytes := encoded(t, m)
	d := describe("manifest.v1+json", mbytes)
	index := encoded(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []descriptor{d}})
	files = append(files, member{m.Config.name(), cfg}, member{d.name(), mbytes}, member{"index.json", index}, member{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)})
	return pack(t, files...), d.Digest
}

func status(version string) member {
	return member{"var/lib/dpkg/status", []byte("Package: sample\nStatus: install ok installed\nArchitecture: amd64\nVersion: " + version + "\n\n")}
}

func submitted(t *testing.T, variant string) (Approval, []byte, []byte, []byte) {
	t.Helper()
	dist := member{"etc/os-release", []byte("ID=debian\nVERSION_ID=12\n")}
	first := pack(t, dist, status("1.0-1"))
	old, oldID := sampleImage(t, map[string]any{}, first)
	if variant == "distribution" {
		dist.data = []byte("ID=debian\nVERSION_ID=13\n")
	}
	files := []member{dist, status("1.0-2")}
	runtime := map[string]any{}
	switch variant {
	case "extra":
		files[1].data = append(files[1].data, []byte("Package: unrelated\nVersion: 3\n\n")...)
	case "ambiguous":
		files[1].data = append(files[1].data, status("1.0-2").data...)
	case "collision":
		files = append(files, member{"app/preload", []byte("surprise")})
	case "runtime":
		runtime["User"] = "123"
	case "downgrade":
		files[1] = status("1.0-0")
	case "wrong-prefix":
		first = pack(t, dist, status("1.0-1"), member{"etc/hostname", []byte("other")})
	}
	newer, newID := sampleImage(t, runtime, pack(t, files...), pack(t, member{"usr/share/doc/package", []byte("new")}))
	upper := member{"app/service", []byte("test service bytes")}
	run := map[string]any{"User": "1001", "WorkingDir": "/app", "Cmd": []string{"never-executed"}}
	switch variant {
	case "overwrite":
		upper = status("1.0-1")
	case "whiteout":
		upper = member{"app/.wh.office", nil}
	case "empty":
		upper = member{"app/empty", nil}
	case "partial":
		upper = member{"app/package-lock.json", []byte("{")}
	case "label":
		run["Labels"] = map[string]string{"org.opencontainers.image.base.digest": oldID}
	}
	original, id := sampleImage(t, run, first, pack(t, upper))
	a := Approval{Schema: "krino.rebase/v1", Tenant: "demo", Platform: "linux/amd64", Original: id, Base: oldID, Replacement: newID, Issued: time.Now().UTC().Add(-time.Minute), Expires: time.Now().UTC().Add(time.Hour), Changes: []PackageChange{{"deb/sample", "1.0-1", "1.0-2"}}}
	if variant == "downgrade" {
		a.Changes[0].To = "1.0-0"
	}
	return a, original, old, newer
}

func TestBuildOCI(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a, original, old, newer := submitted(t, "")
	before := bytes.Clone(original)
	data := encoded(t, a)
	signature := ed25519.Sign(priv, data)
	run := func() ([]byte, *CandidateReview) {
		raw, review, err := BuildOCI(t.Context(), "demo", pub, data, signature, original, old, newer)
		if err != nil {
			t.Fatal(err)
		}
		return raw, review
	}
	out, r := run()
	if !bytes.Equal(original, before) || r.State != "held" || r.Approval != sum(data) || r.Key != sum(pub) || r.Archive != sum(out) ||
		r.Candidate == a.Original || r.Original != a.Original || r.Replacement != a.Replacement || !slices.Equal(r.Changes, a.Changes) || len(r.Holds) == 0 {
		t.Fatalf("bad result %+v", r)
	}
	second, r2 := run()
	if !bytes.Equal(out, second) || !bytes.Equal(encoded(t, r), encoded(t, r2)) {
		t.Fatal("not deterministic")
	}
	candidate, _, err := collect.OfflineInventory(bytes.NewReader(out), r.Candidate, a.Platform, 64<<20)
	if err != nil || len(candidate.Packages) != 1 || candidate.Packages[0].Version != "1.0-2" || candidate.User != "1001" || candidate.Config.WorkingDir != "/app" {
		t.Fatalf("%v %v", candidate, err)
	}
	source, err := readImage(t.Context(), original, a.Original, a.Platform)
	if err != nil {
		t.Fatal(err)
	}
	built, err := readImage(t.Context(), out, r.Candidate, a.Platform)
	if err != nil {
		t.Fatal(err)
	}
	want := source.Layers[1]
	if len(built.Layers) != 3 || built.Layers[2] != want || len(r.ApplicationLayers) != 1 || r.ApplicationLayers[0] != want.Digest ||
		!bytes.Equal(source.blobs[want.name()], built.blobs[want.name()]) || built.config.History != nil {
		t.Fatal("stale provenance or changed application layer")
	}
}

func TestBuildOCIHolds(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"distribution", "extra", "ambiguous", "collision", "runtime", "downgrade", "wrong-prefix", "overwrite", "whiteout", "empty", "partial", "label", "signature", "scope", "changes", "expired", "future", "platform", "substitute", "corrupt", "cancel", "unknown", "duplicate"} {
		t.Run(variant, func(t *testing.T) {
			a, original, old, newer := submitted(t, variant)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch variant {
			case "scope":
				a.Tenant = "another"
			case "changes":
				a.Changes[0].To = "2.0-0"
			case "expired":
				a.Expires = time.Now().UTC().Add(-time.Second)
			case "future":
				a.Issued = time.Now().UTC().Add(time.Minute)
			case "platform":
				a.Platform = "linux/arm64"
			case "substitute":
				old = newer
			case "corrupt":
				original[555] ^= 1
			case "cancel":
				cancel()
			}
			data := encoded(t, a)
			if variant == "unknown" {
				data = append([]byte(`{"install":true,`), data[1:]...)
			}
			if variant == "duplicate" {
				data = append([]byte(`{"tenant":"demo",`), data[1:]...)
			}
			signature := ed25519.Sign(priv, data)
			if variant == "signature" {
				signature[0] ^= 1
			}
			if b, r, e := BuildOCI(ctx, "demo", pub, data, signature, original, old, newer); e == nil || b != nil || r != nil {
				t.Fatal("unexpected candidate")
			}
		})
	}
}

func TestOCISameReleaseOnly(t *testing.T) {
	for _, c := range []struct{ system, kind, from, to string }{
		{"alpine", "apk", "1.2-r0", "1.2-r1"}, {"rhel", "rpm", "1:1.0-1.el9", "1:1.0-2.el9"}, {"ubuntu", "deb", "1:1-1ubuntu1", "1:1-1ubuntu2"},
	} {
		a := Approval{Changes: []PackageChange{{c.kind + "/example", c.from, c.to}}}
		one := asset.Asset{Platform: asset.Platform{Distro: c.system, DistroVersion: "example"}, Packages: []asset.Package{{Type: c.kind, Name: "example", Version: c.from}}}
		two := one
		two.Packages = slices.Clone(one.Packages)
		two.Packages[0].Version = c.to
		if !a.expected(&one, &two) {
			t.Fatal(c)
		}
		two.Packages[0].Arch = "other"
		if a.expected(&one, &two) {
			t.Fatal("unexpected architecture drift")
		}
	}
}
