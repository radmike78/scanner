package collect

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
)

// binDirs are where a shell or a tool would be found on PATH. Facts are
// reported relative to these, and the list travels with them, so "no shell"
// means "no shell where a shell would be", not a claim about every path.
var binDirs = []string{"bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin", "busybox"}

var (
	shellNames   = set("sh", "bash", "ash", "dash", "zsh", "ksh", "busybox")
	pkgMgrNames  = set("apt", "apt-get", "dpkg", "apk", "dnf", "yum", "microdnf", "rpm", "zypper", "pip", "pip3", "npm", "gem")
	netToolNames = set("curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "ftp", "tftp")
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// MaxBinaryBytes bounds how large a single program will be read to look for
// build information. Real Go binaries are tens of megabytes; this is generous
// and still bounded.
const MaxBinaryBytes = 512 << 20

// minBinaryBytes skips files too small to be a Go program, so the scan does
// not read every shell script with an exec bit.
const minBinaryBytes = 256 << 10

// view is the flattened image: the database files worth parsing, and what
// the walk learned about the filesystem on the way past.
type view struct {
	files    map[string][]byte
	tools    map[string]string // path -> kind (shell, package_manager, network_tool)
	setuid   map[string]bool
	caps     map[string]bool
	binaries map[string]goBinary
}

func newView() *view {
	return &view{
		files:    map[string][]byte{},
		tools:    map[string]string{},
		setuid:   map[string]bool{},
		caps:     map[string]bool{},
		binaries: map[string]goBinary{},
	}
}

// remove deletes one path from every index, as a whiteout does.
func (v *view) remove(p string) {
	delete(v.files, p)
	delete(v.tools, p)
	delete(v.setuid, p)
	delete(v.caps, p)
	delete(v.binaries, p)
}

// clear deletes everything under a directory, as an opaque whiteout does.
func (v *view) clear(dir string) {
	prefix := dir + "/"
	for _, m := range []map[string]bool{v.setuid, v.caps} {
		for k := range m {
			if strings.HasPrefix(k, prefix) {
				delete(m, k)
			}
		}
	}
	for k := range v.files {
		if strings.HasPrefix(k, prefix) {
			delete(v.files, k)
		}
	}
	for k := range v.tools {
		if strings.HasPrefix(k, prefix) {
			delete(v.tools, k)
		}
	}
	for k := range v.binaries {
		if strings.HasPrefix(k, prefix) {
			delete(v.binaries, k)
		}
	}
}

// toolKind classifies a path in a bin directory.
func toolKind(p string) string {
	dir, base := path.Dir(p), path.Base(p)
	inBin := false
	for _, d := range binDirs {
		if dir == d {
			inBin = true
			break
		}
	}
	if !inBin {
		return ""
	}
	switch {
	case shellNames[base]:
		return "shell"
	case pkgMgrNames[base]:
		return "package_manager"
	case netToolNames[base]:
		return "network_tool"
	}
	return ""
}

// goBinary is what a Go program records about itself.
type goBinary struct {
	toolchain string
	main      string
	modules   []asset.Package
	functions map[string]bool
}

// maybeGoBinary reads a candidate executable and returns its Go build
// information, or false when it is not a Go program. The bytes are read once,
// parsed, and dropped: only the module list and function names are kept.
func maybeGoBinary(r io.Reader, size int64) (goBinary, bool, error) {
	if size < minBinaryBytes || size > MaxBinaryBytes {
		return goBinary{}, false, nil
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return goBinary{}, false, nil
	}
	if !bytes.Equal(head, []byte("\x7fELF")) {
		return goBinary{}, false, nil
	}
	rest, err := io.ReadAll(io.LimitReader(r, size))
	if err != nil {
		return goBinary{}, false, err
	}
	buf := append(head, rest...)
	ra := bytes.NewReader(buf)

	info, err := buildinfo.Read(ra)
	if err != nil {
		return goBinary{}, false, nil // an ELF file, but not one Go built
	}
	gb := goBinary{toolchain: info.GoVersion, main: info.Main.Path}

	// The standard library is a dependency like any other, versioned by the
	// toolchain that built the program, and it has its own advisories.
	if v := goVersion(info.GoVersion); v != "" {
		gb.modules = append(gb.modules, goModule("stdlib", v))
	}
	if info.Main.Path != "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		gb.modules = append(gb.modules, goModule(info.Main.Path, info.Main.Version))
	}
	for _, d := range info.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace // the replacement is the code that was compiled in
		}
		if m.Path == "" || m.Version == "" {
			continue
		}
		gb.modules = append(gb.modules, goModule(m.Path, m.Version))
	}
	gb.functions = goFunctions(ra)
	return gb, true, nil
}

// goVersion turns "go1.22.4" or "go1.22.4 X:boringcrypto" into "1.22.4".
func goVersion(v string) string {
	v = strings.Fields(v + " ")[0]
	return strings.TrimPrefix(v, "go")
}

func goModule(p, v string) asset.Package {
	v = strings.TrimPrefix(v, "v")
	return asset.Package{
		ID:      "golang:" + p + ":" + v,
		Name:    p,
		Version: v,
		Type:    "golang",
		PURL:    fmt.Sprintf("pkg:golang/%s@v%s", p, v),
		Origin:  asset.OriginImage,
	}
}

// goFunctions reads the names of every function in the program, including
// functions the compiler inlined into their callers.
//
// Inlining is the reason this does not stop at the function table. A small
// vulnerable function is exactly the kind the compiler inlines, and once
// inlined it has no entry of its own in gosym's Funcs — so a check built on
// that list alone would report the vulnerable code absent from a program that
// runs it. The pclntab's function-name table holds the names of inlined
// functions too, because stack traces need them, so the whole name table is
// read and the function list is used only as a fallback.
//
// The runtime needs this table to print stack traces, so it survives
// stripping (-s -w). A binary whose table cannot be read yields an empty set,
// which the caller reports as "could not read", never as "no functions".
func goFunctions(ra io.ReaderAt) map[string]bool {
	f, err := elf.NewFile(ra)
	if err != nil {
		return nil
	}
	defer f.Close()
	pcln := f.Section(".gopclntab")
	if pcln == nil {
		return nil
	}
	data, err := pcln.Data()
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	if names, ok := funcNameTable(data, f.ByteOrder); ok {
		for _, n := range bytes.Split(names, []byte{0}) {
			if len(n) > 0 {
				out[string(n)] = true
			}
		}
	}
	if text := f.Section(".text"); text != nil {
		if tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr)); err == nil {
			for _, fn := range tab.Funcs {
				out[fn.Name] = true
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// funcNameTable slices the function-name table out of a pclntab, for the
// layouts Go has used since 1.16. The header is a magic number, two pad
// bytes, the instruction quantum, the pointer size, and then pointer-sized
// words; which word holds the name table's offset depends on the version.
func funcNameTable(data []byte, order binary.ByteOrder) ([]byte, bool) {
	if len(data) < 8 {
		return nil, false
	}
	magic := order.Uint32(data[0:4])
	ptr := int(data[7])
	if ptr != 4 && ptr != 8 {
		return nil, false
	}
	// The header comes from the image being scanned, which may be hostile:
	// every offset is checked against the table's length while still
	// unsigned, before it becomes an int that could wrap.
	word := func(i int) (int, bool) {
		off := 8 + i*ptr
		if off+ptr > len(data) {
			return 0, false
		}
		var v uint64
		if ptr == 8 {
			v = order.Uint64(data[off:])
		} else {
			v = uint64(order.Uint32(data[off:]))
		}
		if v > uint64(len(data)) {
			return 0, false
		}
		return int(v), true // #nosec G115 -- bounded by len(data) above
	}
	var nameIdx int
	switch magic {
	case 0xfffffff1, 0xfffffff0: // Go 1.20+, Go 1.18–1.19: nfunc, nfiles, textStart, funcname, cu
		nameIdx = 3
	case 0xfffffffa: // Go 1.16–1.17: nfunc, nfiles, funcname, cu
		nameIdx = 2
	default:
		return nil, false
	}
	start, ok1 := word(nameIdx)
	end, ok2 := word(nameIdx + 1)
	if !ok1 || !ok2 || start <= 0 || end <= start || end > len(data) {
		return nil, false
	}
	return data[start:end], true
}

// facts summarises the view for the asset.
func (v *view) facts() *asset.Facts {
	f := &asset.Facts{Checked: binDirs}
	for p, kind := range v.tools {
		switch kind {
		case "shell":
			f.Shells = append(f.Shells, "/"+p)
		case "package_manager":
			f.PackageManagers = append(f.PackageManagers, "/"+p)
		case "network_tool":
			f.NetworkTools = append(f.NetworkTools, "/"+p)
		}
	}
	for p := range v.setuid {
		f.Setuid = append(f.Setuid, "/"+p)
	}
	for p := range v.caps {
		f.FileCapabilities = append(f.FileCapabilities, "/"+p)
	}
	for _, s := range [][]string{f.Shells, f.PackageManagers, f.NetworkTools, f.Setuid, f.FileCapabilities} {
		sort.Strings(s)
	}
	return f
}

// goInventory turns the Go programs found into packages and binaries. A
// module compiled into two programs is one package with two locations,
// because it is one thing to upgrade.
func (v *view) goInventory() ([]asset.Package, []asset.Binary) {
	paths := make([]string, 0, len(v.binaries))
	for p := range v.binaries {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	byID := map[string]*asset.Package{}
	var order []string
	var bins []asset.Binary
	for _, p := range paths {
		gb := v.binaries[p]
		bins = append(bins, asset.Binary{
			Path: "/" + p, Language: "go", Toolchain: gb.toolchain, Main: gb.main,
			FunctionCount: len(gb.functions), Functions: gb.functions,
		})
		for _, m := range gb.modules {
			if existing, ok := byID[m.ID]; ok {
				existing.Locations = append(existing.Locations, "/"+p)
				continue
			}
			m.Locations = []string{"/" + p}
			mm := m
			byID[m.ID] = &mm
			order = append(order, m.ID)
		}
	}
	pkgs := make([]asset.Package, 0, len(order))
	for _, id := range order {
		pkgs = append(pkgs, *byID[id])
	}
	return pkgs, bins
}
