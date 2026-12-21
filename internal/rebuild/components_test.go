package rebuild

import (
	"strings"
	"testing"
)

func TestApplicationComponents(t *testing.T) {
	image := Image{Manifest: "manifest", Layer: "layer"}
	target := map[string][2]string{"test-app": {"1.0", "1.2"}}
	pip := map[string][]byte{"test_app-1.2.dist-info/METADATA": []byte("Name: Test_App\nVersion: 1.2\n\n")}
	npm := map[string][]byte{"node_modules/test-app/package.json": []byte(`{"name":"test-app","version":"1.2"}`)}
	for tool, sample := range map[string]map[string][]byte{"pip": pip, "npm": npm, "pnpm": npm, "yarn": npm} {
		g, e := image.Compare(tool, sample, target, nil)
		if e != nil || g.Targets["test-app"] != "observed" || len(g.Files) != 1 || g.Layer != "layer" {
			t.Fatal(g, e)
		}
		g, e = image.Compare(tool, map[string][]byte{"package-lock.json": []byte("test-app")}, target, nil)
		if e != nil || g.Targets["test-app"] != "unknown" {
			t.Fatal(g, e)
		}
	}
	pip["test_app-1.1.dist-info/METADATA"] = []byte("Name: test-app\nVersion: 1.1\n\n")
	g, err := image.Compare("pip", pip, target, nil)
	if err != nil || g.Targets["test-app"] != "different" {
		t.Fatal(g, err)
	}
	lib := []byte("pinned jar fixture")
	jars := map[string][]byte{"lib/001.jar": lib}
	pins := map[string][2]string{"lab:a:2.0": {"pom", strings.TrimPrefix(ociDigest(lib), "sha256:")}}
	req := map[string][2]string{"lab:a": {"1.0", "2.0"}}
	g, err = image.Compare("Maven", jars, req, pins)
	if err != nil || g.Targets["lab:a"] != "observed" {
		t.Fatal(g, err)
	}
	pins["lab:a:1.0"] = pins["lab:a:2.0"]
	g, err = image.Compare("Maven", jars, req, pins)
	if err != nil || g.Targets["lab:a"] != "unknown" || g.Unknown != 1 {
		t.Fatal(g, err)
	}
}
