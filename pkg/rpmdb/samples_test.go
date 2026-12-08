package rpmdb

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestRealDatabases compares this reader with rpm itself. Set
// KRINO_RPMDB_SAMPLES to a directory of NAME/rpm/ database copies, each with
// a NAME.truth file written by
//
//	rpm --dbpath NAME/rpm -qa --qf '%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}|%{MODULARITYLABEL}\n' | sort
func TestRealDatabases(t *testing.T) {
	dir := os.Getenv("KRINO_RPMDB_SAMPLES")
	if dir == "" {
		t.Skip("set KRINO_RPMDB_SAMPLES")
	}
	truths, _ := filepath.Glob(filepath.Join(dir, "*.truth"))
	if len(truths) == 0 {
		t.Fatal("no samples")
	}
	for _, tf := range truths {
		name := strings.TrimSuffix(filepath.Base(tf), ".truth")
		t.Run(name, func(t *testing.T) {
			files := map[string][]byte{}
			ents, _ := os.ReadDir(filepath.Join(dir, name, "rpm"))
			for _, e := range ents {
				b, err := os.ReadFile(filepath.Join(dir, name, "rpm", e.Name()))
				if err == nil {
					files[e.Name()] = b
				}
			}
			pkgs, format, err := Read(files)
			if err != nil {
				t.Fatalf("%s: %v", format, err)
			}
			var got []string
			for _, p := range pkgs {
				ep := "0"
				if p.Epoch != nil {
					ep = itoa(*p.Epoch)
				}
				mod := p.Modularity
				if mod == "" {
					mod = "(none)"
				}
				got = append(got, strings.Join([]string{p.Name, ep, p.Version, p.Release, p.Arch, p.SourceRPM, mod}, "|"))
			}
			sort.Strings(got)
			raw, _ := os.ReadFile(tf)
			var want []string
			for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if !strings.HasPrefix(l, "gpg-pubkey|") {
					want = append(want, l)
				}
			}
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("%s: %d packages, rpm says %d; first got %q want %q", format, len(got), len(want), first(got), first(want))
			}
			t.Logf("%s: %d packages, identical to rpm", format, len(got))

			// File lists, where rpm -qal output was recorded as NAME.files.
			if raw, err := os.ReadFile(filepath.Join(dir, name+".files")); err == nil {
				var files []string
				for _, p := range pkgs {
					files = append(files, p.Files...)
				}
				sort.Strings(files)
				want := strings.Split(strings.TrimSpace(string(raw)), "\n")
				if strings.Join(files, "\n") != strings.Join(want, "\n") {
					t.Fatalf("file lists: %d paths, rpm says %d", len(files), len(want))
				}
				t.Logf("%d owned paths, identical to rpm", len(files))
			}
		})
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}
