package redhatoval

import (
	"compress/bzip2"
	"os"
	"testing"
	"time"
)

// With KRINO_REAL_OVAL set to a downloaded file, the real thing is read.
func TestRealFile(t *testing.T) {
	path := os.Getenv("KRINO_REAL_OVAL")
	if path == "" {
		t.Skip("set KRINO_REAL_OVAL to a rhel-N-including-unpatched.oval.xml.bz2")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := time.Now()
	defs, err := Parse(bzip2.NewReader(f))
	if err != nil {
		t.Fatal(err)
	}
	ix := &Index{Major: os.Getenv("KRINO_REAL_OVAL_MAJOR"), Defs: defs}
	ix.build()
	t.Logf("%d unfixed definitions in %s", len(defs), time.Since(start).Round(time.Millisecond))
	for _, q := range [][2]string{{"libsolv", ""}, {"python3-six", ""}, {"python38-six", "python38:3.8:8100020231010:abc"}, {"python38-six", ""}} {
		refs := ix.Lookup(q[0], q[1])
		n := 0
		for _, r := range refs {
			if r.CVE == "CVE-2026-155100" || r.CVE == "CVE-2021-28861" {
				t.Logf("  %s (module %q): %s %s, state %s", q[0], q[1], r.CVE, r.Title, r.State(q[0]))
			}
			n++
		}
		t.Logf("%s (module %q): %d definitions", q[0], q[1], n)
	}
	dir := t.TempDir()
	if err := ix.save(dir); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(dir + "/" + fileName(ix.Major))
	t.Logf("index: %d bytes", fi.Size())
}
