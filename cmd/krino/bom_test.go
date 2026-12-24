package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The console hands over what a scan found installed in the two standard
// forms, made from what that scan recorded.
func TestTheConsoleHandsOverABillOfMaterials(t *testing.T) {
	dir := t.TempDir()
	u := startUI(t, dir, recording(t))
	u.signIn()
	id := u.scan("registry.example/shop/web:1.0")
	u.s.sending.Wait()

	code, body := u.do("GET", "/scan/"+id+"/download/bill-of-materials.cdx.json", "", nil)
	if code != 200 {
		t.Fatalf("CycloneDX: %d %s", code, body)
	}
	var cdx struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct {
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Name string `json:"name"`
		} `json:"components"`
	}
	// The stand-in scan records the image and no packages; what a real
	// image gives is checked against the published schemas outside the
	// tests (docs/bill-of-materials.md).
	if err := json.Unmarshal([]byte(body), &cdx); err != nil || cdx.BomFormat != "CycloneDX" || cdx.SpecVersion != "1.6" || cdx.Metadata.Component.Name != "registry.example/shop/web:1.0" {
		t.Fatalf("CycloneDX document: %v %+v", err, cdx)
	}
	code, body = u.do("GET", "/scan/"+id+"/download/bill-of-materials.spdx.json", "", nil)
	var spdx struct {
		Version  string `json:"spdxVersion"`
		Packages []any  `json:"packages"`
	}
	if err := json.Unmarshal([]byte(body), &spdx); code != 200 || err != nil || spdx.Version != "SPDX-2.3" || len(spdx.Packages) != len(cdx.Components)+1 {
		t.Fatalf("SPDX: %d %v %+v against %d components", code, err, spdx.Version, len(cdx.Components))
	}
	// Asking twice gives the same file: it is made from what was recorded.
	if _, again := u.do("GET", "/scan/"+id+"/download/bill-of-materials.spdx.json", "", nil); again != body {
		t.Error("the same scan gave two different bills of materials")
	}
	found := false
	for _, e := range u.activity() {
		found = found || (e.Action == "downloaded a report" && e.Detail == "bill-of-materials.cdx.json")
	}
	if !found {
		t.Error("the download is not in the activity record")
	}

	// The same from the command line, from the scan the console kept.
	bundle := filepath.Join(dir, id, "bundle.json")
	var out bytes.Buffer
	if err := bomCmd(&out, []string{"--bundle", bundle}); err != nil || !strings.Contains(out.String(), `"bomFormat": "CycloneDX"`) {
		t.Fatalf("krino bom: %v %.80s", err, out.String())
	}
	file := filepath.Join(t.TempDir(), "web.spdx.json")
	if err := bomCmd(&out, []string{"--bundle", bundle, "--format", "SPDX", "--output", file}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(file); err != nil || !strings.Contains(string(b), `"spdxVersion": "SPDX-2.3"`) {
		t.Fatalf("the file krino bom wrote: %v", err)
	}
	if err := bomCmd(&out, []string{"--bundle", bundle, "--format", "swid"}); err == nil {
		t.Error("an unknown format was accepted")
	}
	if err := bomCmd(&out, nil); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Errorf("no scan named: %v", err)
	}
}
