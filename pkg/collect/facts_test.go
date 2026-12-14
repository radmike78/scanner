package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

type entryT struct {
	name     string
	body     []byte
	mode     int64
	typeflag byte
	link     string
	pax      map[string]string
}

func rawLayer(t *testing.T, entries ...entryT) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body)), Typeflag: tf, Linkname: e.link, PAXRecords: e.pax}
		if tf != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	zw.Close()
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestTheWalkRecordsWhatAnAttackerCouldUse(t *testing.T) {
	v, err := walk([]v1.Layer{
		rawLayer(t,
			entryT{name: "bin/dash", body: []byte("x"), mode: 0o755},
			entryT{name: "bin/sh", typeflag: tar.TypeSymlink, link: "dash"},
			entryT{name: "usr/bin/apt-get", body: []byte("x"), mode: 0o755},
			entryT{name: "usr/bin/curl", body: []byte("x"), mode: 0o755},
			entryT{name: "usr/bin/passwd", body: []byte("x"), mode: 0o4755},
			entryT{name: "usr/bin/ping", body: []byte("x"), mode: 0o755, pax: map[string]string{"SCHILY.xattr.security.capability": "\x01"}},
			entryT{name: "opt/app/curl", body: []byte("x"), mode: 0o755}, // not on PATH
			entryT{name: "etc/shadow", body: []byte("x"), mode: 0o6640},  // setuid bits but not executable
		),
		// A later layer removes curl, as a hardening step would.
		rawLayer(t, entryT{name: "usr/bin/.wh.curl", body: nil, mode: 0o644}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	f := v.facts()
	if strings.Join(f.Shells, ",") != "/bin/dash,/bin/sh" {
		t.Errorf("shells = %v", f.Shells)
	}
	if strings.Join(f.PackageManagers, ",") != "/usr/bin/apt-get" {
		t.Errorf("package managers = %v", f.PackageManagers)
	}
	if len(f.NetworkTools) != 0 {
		t.Errorf("network tools = %v: curl was whited out", f.NetworkTools)
	}
	if strings.Join(f.Setuid, ",") != "/usr/bin/passwd" {
		t.Errorf("setuid = %v", f.Setuid)
	}
	if strings.Join(f.FileCapabilities, ",") != "/usr/bin/ping" {
		t.Errorf("file capabilities = %v", f.FileCapabilities)
	}
}

// The test binary is itself a Go program with build information and a
// function table, which makes it a real fixture rather than a synthetic one.
func TestAGoProgramYieldsItsModulesAndFunctions(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	v, err := walk([]v1.Layer{rawLayer(t, entryT{name: "usr/local/bin/app", body: body, mode: 0o755})}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	pkgs, bins := v.goInventory()
	if len(bins) != 1 {
		t.Fatalf("binaries = %d, want 1", len(bins))
	}
	b := bins[0]
	if b.Path != "/usr/local/bin/app" || b.Language != "go" || !strings.HasPrefix(b.Toolchain, "go1.") {
		t.Errorf("binary = %+v", b)
	}
	if b.FunctionCount < 1000 || !b.Functions["testing.(*T).Run"] {
		t.Errorf("function table: %d functions, testing.(*T).Run present=%v", b.FunctionCount, b.Functions["testing.(*T).Run"])
	}
	var stdlib, ggcr bool
	for _, p := range pkgs {
		if p.Name == "stdlib" && p.Type == "golang" && !strings.HasPrefix(p.Version, "go") {
			stdlib = true
		}
		if p.Name == "github.com/google/go-containerregistry" && p.Locations[0] == "/usr/local/bin/app" {
			ggcr = true
		}
	}
	if !stdlib || !ggcr {
		t.Errorf("modules: stdlib=%v go-containerregistry=%v in %d packages", stdlib, ggcr, len(pkgs))
	}
}

func TestSmallOrNonELFExecutablesAreNotRead(t *testing.T) {
	script := append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte("#"), minBinaryBytes)...)
	v, err := walk([]v1.Layer{rawLayer(t,
		entryT{name: "usr/bin/tool", body: []byte("\x7fELF tiny"), mode: 0o755},
		entryT{name: "usr/bin/script", body: script, mode: 0o755},
	)}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.binaries) != 0 {
		t.Errorf("binaries = %v", v.binaries)
	}
}

// A small function the compiler inlines has no entry of its own in the
// function list gosym exposes. If the check stopped there it would report a
// vulnerable function "absent" from a program that runs it. This builds a
// real program where that happens and proves the name table catches it.
func TestInlinedFunctionsAreStillFound(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no Go toolchain to build the fixture with")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/inl\ngo 1.22\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(`package main

import "os"

//go:noinline
func kept(n int) int { return n * 3 }

func tiny(n int) int { return n + 1 }

func main() { os.Exit(kept(tiny(len(os.Args))) - 99) }
`), 0o644)
	bin := filepath.Join(dir, "inl")
	cmd := exec.Command(goTool, "build", "-ldflags=-s -w", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("could not build fixture: %v\n%s", err, out)
	}
	body, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	fns := goFunctions(bytes.NewReader(body))
	if !fns["main.kept"] {
		t.Fatal("main.kept missing: the table was not read at all")
	}
	if !fns["main.tiny"] {
		t.Error("main.tiny was inlined and not found: a vulnerable inlined function would be reported absent")
	}
}

// The function table comes from the image under scan. A crafted header must
// be refused, never followed off the end of the buffer.
func TestAHostileFunctionTableHeaderIsRefused(t *testing.T) {
	for name, words := range map[string][]uint64{
		"offset past the end": {1, 1, 0x1000, 1 << 40, 1 << 41},
		"wraps negative":      {1, 1, 0x1000, 1<<63 + 5, 1<<63 + 9},
		"end before start":    {1, 1, 0x1000, 60, 50},
	} {
		data := make([]byte, 64)
		binary.LittleEndian.PutUint32(data, 0xfffffff1)
		data[7] = 8
		for i, w := range words {
			binary.LittleEndian.PutUint64(data[8+i*8:], w)
		}
		if _, ok := funcNameTable(data, binary.LittleEndian); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzFunctionTableHeader(f *testing.F) {
	f.Add([]byte("\xf1\xff\xff\xff\x00\x00\x01\x08"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if b, ok := funcNameTable(data, binary.LittleEndian); ok && len(b) > len(data) {
			t.Fatal("slice larger than input")
		}
	})
}

// A static PIE linked externally (as FIPS builds often are) has no
// .gopclntab section; the table lives inside .data.rel.ro. Built here with
// the same flags, it must still be read.
func TestATableInsideDataRelRoIsFound(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no Go toolchain")
	}
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("external linking needs a C toolchain")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/pie\ngo 1.22\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"x\") }\n"), 0o644)
	bin := filepath.Join(dir, "pie")
	cmd := exec.Command(goTool, "build", "-buildmode=pie", "-ldflags=-s -w -linkmode=external -extldflags=-static-pie", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1", "GOFLAGS=-mod=mod", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("could not build a static PIE here: %v\n%s", err, out)
	}
	body, _ := os.ReadFile(bin)
	fns := goFunctions(bytes.NewReader(body))
	if !fns["main.main"] || !fns["fmt.Println"] {
		t.Errorf("functions read: %d, main.main=%v", len(fns), fns["main.main"])
	}
}

func TestRegistryCertificateVerificationRequired(t *testing.T) {
	if _, err := transport(Options{SkipTLSVerify: true}); err == nil {
		t.Fatal("certificate verification disabled")
	}
}
