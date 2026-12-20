package rebuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/collect"
)

// Inert entries only. In particular, file names denoting runtimes are
// regular, non-executable text. These tests never run image contents.
type ociFixtureEntry struct {
	name string
	kind byte
	mode int64
	body []byte
}

func ociFixtureTar(t *testing.T, files ...ociFixtureEntry) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, f := range files {
		h := tar.Header{Name: f.name, Typeflag: f.kind, Mode: f.mode, Size: int64(len(f.body)), Format: tar.FormatUSTAR}
		if f.kind == tar.TypeSymlink || f.kind == tar.TypeLink {
			h.Linkname = "elsewhere"
		}
		if e := w.WriteHeader(&h); e != nil {
			t.Fatal(e)
		}
		if _, e := w.Write(f.body); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return out.Bytes()
}

func ociFixture(t *testing.T, scenario string) ([]byte, string) {
	t.Helper()
	encode := func(v any) []byte {
		data, e := json.Marshal(v, json.Deterministic(true))
		if e != nil {
			t.Fatal(e)
		}
		return data
	}
	const mt = "application/vnd.oci.image."
	files := []ociFixtureEntry{{"oci-layout", tar.TypeReg, 0400, []byte(`{"imageLayoutVersion":"1.0.0"}`)}}
	hash := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	desc := func(typ string, b []byte) map[string]any {
		id := hash(b)
		files = append(files, ociFixtureEntry{"blobs/sha256/" + id[7:], tar.TypeReg, 0400, b})
		return map[string]any{"mediaType": mt + typ, "digest": id, "size": len(b)}
	}
	diff := []string{}
	layers := []any{}
	entries := []ociFixtureEntry{
		{"usr/local/bin/python3", tar.TypeReg, 0444, []byte("marker")},
		{"usr/local/bin/node", tar.TypeReg, 0444, []byte("marker")},
		{"usr/bin/java", tar.TypeReg, 0444, []byte("marker")},
	}
	switch scenario {
	case "missing":
		entries = entries[1:]
	case "setuid":
		entries[0].mode = 04755
	case "parent":
		entries = append(entries, ociFixtureEntry{"usr/local", tar.TypeDir, 0777, nil})
	case "opt":
		entries = append(entries, ociFixtureEntry{"opt/", tar.TypeDir, 0755, nil})
	case "occupied":
		entries = append(entries, ociFixtureEntry{"./opt/krino-app/config", tar.TypeReg, 0600, []byte("other")})
	case "existing":
		entries = append(entries, ociFixtureEntry{"opt/krino-app", tar.TypeDir, 0755, nil})
	case "ancestor":
		entries = append(entries, ociFixtureEntry{"opt", tar.TypeReg, 0400, []byte("other")})
	case "world":
		entries = append(entries, ociFixtureEntry{"opt", tar.TypeDir, 0777, nil})
	case "whiteout":
		entries = append(entries, ociFixtureEntry{"var/.wh.old", tar.TypeReg, 0400, nil})
	case "opaque":
		entries = append(entries, ociFixtureEntry{"opt/.wh..wh..opq", tar.TypeReg, 0400, nil})
	case "symlink":
		entries = append(entries, ociFixtureEntry{"opt", tar.TypeSymlink, 0777, nil})
	case "hardlink":
		entries = append(entries, ociFixtureEntry{"opt", tar.TypeLink, 0400, nil})
	case "traversal":
		entries = append(entries, ociFixtureEntry{"../file", tar.TypeReg, 0400, nil})
	}
	if !strings.HasPrefix(scenario, "scratch") {
		raw := ociFixtureTar(t, entries...)
		diff = append(diff, hash(raw))
		if scenario == "diff" {
			diff[0] = hash(nil)
		}
		var compressed bytes.Buffer
		z := gzip.NewWriter(&compressed)
		if _, e := z.Write(raw); e != nil {
			t.Fatal(e)
		}
		if e := z.Close(); e != nil {
			t.Fatal(e)
		}
		layer := desc("layer.v1.tar+gzip", compressed.Bytes())
		if scenario == "tamper" {
			files[len(files)-1].body[8] ^= 1
		}
		if scenario == "size" {
			layer["size"] = len(raw) + 1
		}
		if scenario == "url" {
			layer["urls"] = []string{"https://invalid.example/elsewhere"}
		}
		layers = append(layers, layer)
		if scenario == "layers" {
			for i := range 15 {
				extra := ociFixtureTar(t, ociFixtureEntry{fmt.Sprintf("item%d", i), tar.TypeReg, 0400, nil})
				diff = append(diff, hash(extra))
				layers = append(layers, desc("layer.v1.tar", extra))
			}
		}
	}
	config := map[string]any{
		"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": diff},
		"config":  map[string]any{"User": "0", "Env": []string{"INHERITED=discard-me"}, "Entrypoint": []string{"/old"}, "Volumes": map[string]any{"/opt": map[string]any{}}},
		"history": []map[string]string{{"created_by": "old build note"}},
	}
	switch scenario {
	case "arm":
		config["architecture"] = "arm64"
		config["variant"] = "v8"
	case "scratch-os":
		config["os"] = "windows"
	case "scratch-no-diff":
		config["rootfs"] = map[string]string{"type": "layers"}
	}
	configRef := desc("config.v1+json", encode(config))
	if scenario == "scratch-config" {
		configRef["digest"] = hash(nil)
	}
	image := map[string]any{"schemaVersion": 2, "mediaType": mt + "manifest.v1+json", "layers": layers, "config": configRef}
	if scenario == "scratch-null" {
		// json/v2 emits a nil slice as []. Use untyped nil for explicit null.
		image["layers"] = nil
	}
	m := desc("manifest.v1+json", encode(image))
	if scenario == "platform" {
		m["platform"] = map[string]string{"os": "linux", "architecture": "arm64"}
	}
	list := []any{m}
	if scenario == "multiple" {
		list = append(list, m)
	}
	index := encode(map[string]any{"schemaVersion": 2, "mediaType": mt + "index.v1+json", "manifests": list})
	files = append(files, ociFixtureEntry{"index.json", tar.TypeReg, 0400, index})
	if scenario == "scratch-extra" {
		files = append(files, ociFixtureEntry{"extra", tar.TypeReg, 0400, []byte("x")})
	}
	if scenario == "duplicate" {
		files = append(files, files[0])
	}
	raw := ociFixtureTar(t, files...)
	if scenario == "trailing" {
		raw = append(raw, raw...)
	}
	if scenario == "truncated" {
		raw = raw[:len(raw)-512]
	}
	return raw, m["digest"].(string)
}

func TestOCIConstruction(t *testing.T) {
	for _, test := range []struct {
		name, platform string
		argv           []string
	}{
		{"runtime", "linux/amd64", []string{"/usr/local/bin/python3", "src/app.py"}},
		{"arm", "linux/arm64/v8", []string{"/usr/local/bin/node", "index.js"}},
		{"opt", "linux/amd64", []string{"/usr/bin/java", "-jar", "application.jar"}},
		{"scratch", "linux/amd64", []string{"/usr/local/bin/node", "src/main.mjs"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, pin := ociFixture(t, test.name)
			copyBase := bytes.Clone(raw)
			entry := test.argv[len(test.argv)-1]
			files := map[string][]byte{
				entry:                            []byte("synthetic application bytes"),
				"data/readme":                    []byte("approved content"),
				"data/empty":                     {},
				"node_modules/@lab/dep/index.js": []byte("dependency marker"),
				"sample-1.0.dist-info/METADATA":  []byte("Name: sample\nVersion: 1.0\n\n"),
			}
			img, err := Assemble(raw, pin, files, test.argv)
			if err != nil {
				t.Fatal(err)
			}
			again, err := Assemble(raw, pin, maps.Clone(files), test.argv)
			if err != nil || !bytes.Equal(img.Archive, again.Archive) || again.Manifest != img.Manifest ||
				again.Layer != img.Layer || !bytes.Equal(raw, copyBase) || img.Manifest == pin {
				t.Fatal("non-repeatable assembly or changed input", err)
			}
			asset, _, err := collect.OfflineInventory(bytes.NewReader(img.Archive), img.Manifest, test.platform, 64<<20)
			if err != nil || asset.User != "65532:65532" || asset.Config.WorkingDir != "/opt/krino-app" ||
				!slices.Equal(asset.Config.Entrypoint, test.argv) || len(asset.Packages) != 1 || asset.Packages[0].Name != "sample" {
				t.Fatal(err, asset)
			}
			if bytes.Contains(img.Archive, []byte("discard-me")) || bytes.Contains(img.Archive, []byte("old build note")) ||
				bytes.Contains(img.Archive, []byte("Volumes")) {
				t.Fatal("inherited unsafe metadata")
			}
			if bytes.Contains(img.Archive, []byte("PYTHONPATH=/opt/krino-app")) != strings.HasSuffix(entry, ".py") {
				t.Fatal("wrong runtime environment")
			}
			old, err := ociRead(raw, pin)
			if err != nil {
				t.Fatal(err)
			}
			built, err := ociRead(img.Archive, img.Manifest)
			if err != nil || len(built.layers) != len(old.layers)+1 || !slices.Equal(old.layers, built.layers[:len(old.layers)]) {
				t.Fatal("base descriptor mismatch", err)
			}
			for _, d := range old.layers {
				if !bytes.Equal(old.files[d.key()], built.files[d.key()]) {
					t.Fatal("base layer modified")
				}
			}
			last := built.layers[len(old.layers)]
			body := built.files[last.key()]
			if last.Digest != img.Layer || fmt.Sprintf("sha256:%x", sha256.Sum256(body)) != img.Layer {
				t.Fatal("unbound layer")
			}
			found := map[string][]byte{}
			tr := tar.NewReader(bytes.NewReader(body))
			for {
				h, e := tr.Next()
				if e == io.EOF {
					break
				}
				if e != nil || h.Uid != 0 || h.Gid != 0 || h.Mode&0222 != 0 {
					t.Fatal("unsafe owner or mode")
				}
				if h.Typeflag == tar.TypeDir {
					if h.Mode != 0555 || (h.Name == "opt" && test.name == "opt") {
						t.Fatal("changed directory")
					}
					continue
				}
				name, ok := strings.CutPrefix(h.Name, "opt/krino-app/")
				if !ok || h.Mode != 0444 || h.Typeflag != tar.TypeReg {
					t.Fatal("unsafe file")
				}
				data, e := io.ReadAll(tr)
				if e != nil {
					t.Fatal(e)
				}
				found[name] = data
			}
			if !maps.EqualFunc(files, found, bytes.Equal) {
				t.Fatal("application files differ")
			}
		})
	}
}

func TestOCIBaseRefusals(t *testing.T) {
	for _, mode := range []string{"missing", "setuid", "parent", "occupied", "existing", "ancestor", "world", "whiteout", "opaque", "symlink", "hardlink", "traversal", "diff", "tamper", "size", "url", "layers", "scratch-os", "scratch-no-diff", "scratch-null", "scratch-config", "scratch-extra", "platform", "multiple", "duplicate", "trailing", "truncated", "pin"} {
		t.Run(mode, func(t *testing.T) {
			base, pin := ociFixture(t, mode)
			if mode == "pin" {
				pin = "sha256:" + strings.Repeat("0", 64)
			}
			img, err := Assemble(base, pin, map[string][]byte{"test.py": {1}}, []string{"/usr/local/bin/python3", "test.py"})
			if img != nil || err == nil {
				t.Fatal("unsafe base accepted")
			}
		})
	}
}

func TestOCIRejectApplication(t *testing.T) {
	base, pin := ociFixture(t, "runtime")
	files := map[string][]byte{"src/app.py": []byte("marker")}
	args := []string{"/usr/local/bin/python3", "src/app.py"}
	bad := func(f map[string][]byte, command []string) {
		t.Helper()
		if image, e := Assemble(base, pin, f, command); e == nil || image != nil {
			t.Fatal("unexpected application image", command)
		}
	}
	for _, name := range []string{"", "../file", "dir//file", "dir/./file", "/src/absolute", "dir/.wh.file", "dir\\file", "src", "Src", "Src/app.py", "Src/other.py", "src/app.py/sub", "src/App.py/sub", "file name", "\x00", "--option", "sitecustomize.py", "data/auth.json", "id_rsa", ".npmrc", ".env", "native.so", "key.pfx", strings.Repeat("a/", 24) + "file", strings.Repeat("b", 91)} {
		f := maps.Clone(files)
		f[name] = []byte("marker")
		bad(f, args)
	}
	bad(nil, args)
	bad(map[string][]byte{"src/app.py": {}}, args)
	for _, data := range [][]byte{[]byte("\x7fELF"), []byte("MZ\x90\x00"), []byte("-----BEGIN " + "PRIVATE KEY" + "-----")} {
		f := maps.Clone(files)
		f["content"] = data
		bad(f, args)
	}
	for _, command := range [][]string{nil, {}, {"sh"}, {"sh", "src/app.py"}, {"/usr/local/bin/python3", "-c", "src/app.py"},
		{"/usr/local/bin/python3", "missing.py"}, {"/usr/bin/java", "src/app.py"}, {"/usr/bin/java", "-jar", "src/app.py"},
		{"/usr/local/bin/node", "src/app.py"}, {"/usr/local/bin/python3", "src/app.py", "extra"}} {
		bad(files, command)
	}
	tooMany := maps.Clone(files)
	for i := range 2048 {
		tooMany[fmt.Sprint(i)] = nil
	}
	bad(tooMany, args)
	chunk := make([]byte, (16<<20)+1)
	bad(map[string][]byte{"src/app.py": chunk}, args)
	bad(map[string][]byte{"src/app.py": chunk[:16<<20], "other": chunk[:9<<20]}, args)
}

func TestOCIApplicationContentBinding(t *testing.T) {
	base, pin := ociFixture(t, "runtime")
	files := map[string][]byte{"x.py": {1}, "y.py": {2}}
	makeImage := func(entry string) *Image {
		t.Helper()
		image, e := Assemble(base, pin, files, []string{"/usr/local/bin/python3", entry})
		if e != nil {
			t.Fatal(e)
		}
		return image
	}
	x, y := makeImage("x.py"), makeImage("y.py")
	if x.Layer != y.Layer || x.Manifest == y.Manifest {
		t.Fatal("startup is not bound to the configuration")
	}
	files["x.py"][0] = 3
	z := makeImage("x.py")
	if x.Layer == z.Layer || x.Manifest == z.Manifest {
		t.Fatal("content is not bound to the candidate")
	}
	pos := bytes.Index(x.Archive, []byte("x.py"))
	if pos < 0 {
		t.Fatal("missing application")
	}
	x.Archive[pos] ^= 1
	if _, _, err := collect.OfflineInventory(bytes.NewReader(x.Archive), x.Manifest, "linux/amd64", 64<<20); err == nil {
		t.Fatal("modified output accepted")
	}
}
