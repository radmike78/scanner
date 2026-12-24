package collect

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"path"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/contentscan"
	"github.com/radmike78/scanner/pkg/mcpconfig"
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
	// contentSets gathers Red Hat content sets from every layer, because a
	// later layer's /root/buildinfo replaces the base image's record of the
	// repositories its packages came from.
	contentSets map[string]bool
	// leaks are the credentials and signs of harm found in each file, and
	// buried those in files a later layer removed or replaced. A removed
	// file is gone from what the image shows and is still in the image.
	leaks  map[string][]contentscan.Hit
	buried []contentscan.Hit
	// mcp are the MCP servers each settings file sets up for a model.
	mcp map[string][]mcpconfig.Server
}

// maxLeaks bounds how many hits are carried. An image with more than this
// has one problem, said enough times.
const maxLeaks = 200

func (v *view) note(p string, hits []contentscan.Hit) {
	if len(hits) > 0 {
		v.leaks[p] = append(v.leaks[p], hits...)
	}
}

func (v *view) bury(hits []contentscan.Hit) {
	for _, h := range hits {
		if len(v.buried) >= maxLeaks {
			return
		}
		h.Buried = true
		v.buried = append(v.buried, h)
	}
}

func newView() *view {
	return &view{
		files:    map[string][]byte{},
		tools:    map[string]string{},
		setuid:   map[string]bool{},
		caps:     map[string]bool{},
		binaries: map[string]goBinary{},

		contentSets: map[string]bool{},
		leaks:       map[string][]contentscan.Hit{},
		mcp:         map[string][]mcpconfig.Server{},
	}
}

// remove deletes one path from every index, as a whiteout does.
func (v *view) remove(p string) {
	delete(v.files, p)
	delete(v.tools, p)
	delete(v.setuid, p)
	delete(v.caps, p)
	delete(v.binaries, p)
	delete(v.mcp, p)
	if hits, ok := v.leaks[p]; ok {
		v.bury(hits)
		delete(v.leaks, p)
	}
}

// masked reports whether a whiteout in a later layer hides a path.
func masked(name string, hidden map[string]bool) bool {
	if hidden["."] || hidden[name] {
		return true
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' && hidden[name[:i]] {
			return true
		}
	}
	return false
}

// Whiteouts affect only the lower filesystem, even when the marker follows
// a replacement in the tar. Mask whole subtrees without walking the inventory
// for every deletion. Preserve historical repository origin across layers.
func overlayIndex[T any](lower, upper map[string]T, hidden map[string]bool) {
	maps.DeleteFunc(lower, func(name string, _ T) bool { return masked(name, hidden) })
	maps.Copy(lower, upper)
}

func (v *view) overlay(upper *view, hidden map[string]bool) {
	overlayIndex(v.files, upper.files, hidden)
	overlayIndex(v.tools, upper.tools, hidden)
	overlayIndex(v.setuid, upper.setuid, hidden)
	overlayIndex(v.caps, upper.caps, hidden)
	overlayIndex(v.binaries, upper.binaries, hidden)
	overlayIndex(v.mcp, upper.mcp, hidden)
	maps.Copy(v.contentSets, upper.contentSets)
	for name, hits := range v.leaks {
		if masked(name, hidden) {
			v.bury(hits)
			delete(v.leaks, name)
		}
	}
	maps.Copy(v.leaks, upper.leaks)
	v.bury(upper.buried)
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
		// A Python environment keeps its own pip beside its own
		// libraries, wherever it was made: /opt/app-root/bin/pip,
		// /opt/venv/bin/pip. It is the pip that manages those libraries.
		if (base == "pip" || base == "pip3") && strings.HasSuffix(dir, "/bin") {
			return "package_manager"
		}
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
	out := map[string]bool{}
	addNames := func(names []byte) {
		for _, n := range bytes.Split(names, []byte{0}) {
			if len(n) > 0 {
				out[string(n)] = true
			}
		}
	}
	pcln := f.Section(".gopclntab")
	if pcln == nil {
		// Built with an external linker as a static PIE (common for FIPS
		// builds), the table has no section of its own: it sits inside
		// .data.rel.ro. It is found by its own header and accepted only if
		// it holds the runtime's entry point, which every Go program has.
		for _, name := range []string{".data.rel.ro", ".rodata", ".noptrdata"} {
			sec := f.Section(name)
			if sec == nil {
				continue
			}
			data, err := sec.Data()
			if err != nil {
				continue
			}
			if names, ok := findFuncNames(data, f.ByteOrder); ok {
				addNames(names)
				break
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	data, err := pcln.Data()
	if err != nil {
		return nil
	}
	if names, ok := funcNameTable(data, f.ByteOrder); ok {
		addNames(names)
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

// findFuncNames searches a data section for an embedded pclntab and returns
// its function-name table.
func findFuncNames(data []byte, order binary.ByteOrder) ([]byte, bool) {
	var magics [][]byte
	for _, m := range []uint32{0xfffffff1, 0xfffffff0, 0xfffffffa} {
		b := make([]byte, 4)
		order.PutUint32(b, m)
		magics = append(magics, b)
	}
	for _, magic := range magics {
		for off := 0; off+8 <= len(data); {
			i := bytes.Index(data[off:], magic)
			if i < 0 {
				break
			}
			at := off + i
			off = at + 1
			h := data[at:]
			if len(h) < 8 || h[4] != 0 || h[5] != 0 || (h[6] != 1 && h[6] != 2 && h[6] != 4) || (h[7] != 4 && h[7] != 8) {
				continue
			}
			names, ok := funcNameTable(h, order)
			if ok && bytes.Contains(names, []byte("runtime.main\x00")) {
				return names, true
			}
		}
	}
	return nil, false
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
		return int(v), true // #nosec G115 -- Unsigned offset bounded above by len(data), representable as int.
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
	// What the image shows first, then what it only hides. A credential
	// that is still in its file is not said a second time for an earlier
	// copy of the same file.
	for _, servers := range v.mcp {
		for _, s := range servers {
			s.File = "/" + s.File
			f.MCP = append(f.MCP, s)
		}
	}
	sort.Slice(f.MCP, func(i, j int) bool {
		if f.MCP[i].File != f.MCP[j].File {
			return f.MCP[i].File < f.MCP[j].File
		}
		return f.MCP[i].Name < f.MCP[j].Name
	})
	shown := map[string]bool{}
	var all []contentscan.Hit
	for _, hits := range v.leaks {
		for _, h := range hits {
			shown[h.Path+"\x00"+h.Rule] = true
			all = append(all, h)
		}
	}
	seen := map[string]bool{}
	for _, h := range v.buried {
		key := h.Path + "\x00" + h.Rule
		if !shown[key] && !seen[key] {
			seen[key] = true
			all = append(all, h)
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Buried != all[j].Buried {
			return !all[i].Buried
		}
		if all[i].Path != all[j].Path {
			return all[i].Path < all[j].Path
		}
		return all[i].Line < all[j].Line
	})
	for _, h := range all {
		h.Path = "/" + h.Path
		switch {
		case h.Kind == contentscan.Secret && len(f.Secrets) < maxLeaks:
			f.Secrets = append(f.Secrets, h)
		case h.Kind == contentscan.Suspicious && len(f.Suspicious) < maxLeaks:
			f.Suspicious = append(f.Suspicious, h)
		}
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
