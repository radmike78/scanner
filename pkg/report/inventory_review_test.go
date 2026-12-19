package report

import "testing"

func TestEnginePackages(t *testing.T) {
	const item = `{"id":"os/test","type":"deb","name":"test","version":"1.0"}`
	raw := []byte("[" + item + "]")
	row := RunCoverage{Status: "complete", Asset: "image", Image: &ImageEvidence{Manifest: "image", Packages: 1, Inventory: contextHash(raw)}}
	m, e := EnginePackages(raw, row)
	if e != nil || m["os/test"] != (Software{Type: "deb", Name: "test", Version: "1.0"}) {
		t.Fatal(m, e)
	}
	if _, e := EnginePackages(append(raw, ' '), row); e == nil {
		t.Fatal("unbound bytes")
	}
	row.Image.Packages = 2
	if _, e := EnginePackages(raw, row); e == nil {
		t.Fatal("count mismatch")
	}
	duplicate := []byte("[" + item + "," + item + "]")
	row.Image.Inventory = contextHash(duplicate)
	if _, e := EnginePackages(duplicate, row); e == nil {
		t.Fatal("duplicate accepted")
	}
}
