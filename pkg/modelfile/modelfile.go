// Package modelfile recognises AI model files and says whether loading one
// can run code.
//
// A model is usually thought of as data. Several of the common file formats
// are not: they are Python "pickle" streams, and a pickle is a small program
// that the loader runs in order to rebuild the objects. A model file in one
// of those formats can start a shell the moment an application loads it, and
// models are routinely downloaded from public hubs and copied into images.
//
// Nothing here runs or loads a model. A pickle is read instruction by
// instruction to see what it would import, which is what decides whether it
// only rebuilds tensors or reaches for the operating system.
package modelfile

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"path"
	"sort"
	"strings"
)

// Risk is whether loading a file can run code.
type Risk string

const (
	// RunsCommands: the file was read and would import code that runs
	// commands, opens connections or evaluates text when loaded.
	RunsCommands Risk = "runs_commands"
	// CanRunCode: the format lets a file run code when loaded. Either
	// nothing suspicious was seen in this one, or it could not be read.
	CanRunCode Risk = "can_run_code"
	// DataOnly: the format holds numbers and settings, not code.
	DataOnly Risk = "data_only"
	// Unclear: the extension is used for both kinds of file.
	Unclear Risk = "unclear"
)

// File is one model file found in an image.
type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Format is the format in plain words: "PyTorch checkpoint (pickle)".
	Format string `json:"format"`
	Risk   Risk   `json:"risk"`
	// Inspected is true when the file's contents were read, not just its name.
	Inspected bool `json:"inspected"`
	// Suspicious are the imports that make a file RunsCommands, as
	// module.name: "os.system".
	Suspicious []string `json:"suspicious_imports,omitempty"`
	// Unrecognised are imports that are neither known machine-learning
	// code nor known to be dangerous.
	Unrecognised []string `json:"unrecognised_imports,omitempty"`
	// Note says anything else worth knowing, such as why it was not read.
	Note string `json:"note,omitempty"`
	// SHA256 is the digest of the whole file, so the model that is
	// deployed can be told from the one that was approved.
	SHA256 string `json:"sha256,omitempty"`
}

// MaxInspect is the largest file whose contents are read. Weights make
// files large; the instructions that rebuild them are small, but in the
// newer PyTorch layout they are found from the end of the file, so the
// whole file has to be in hand.
const MaxInspect = 256 << 20

// kind is what is known about a format from its name alone.
type kind struct {
	format string
	risk   Risk
	pickle bool // contents can be read as a pickle
}

var byExt = map[string]kind{
	".pkl":         {"Python pickle", CanRunCode, true},
	".pickle":      {"Python pickle", CanRunCode, true},
	".dill":        {"Python pickle (dill)", CanRunCode, true},
	".joblib":      {"joblib file (pickle)", CanRunCode, true},
	".pt":          {"PyTorch model (pickle)", CanRunCode, true},
	".pth":         {"PyTorch model (pickle)", CanRunCode, true},
	".ckpt":        {"model checkpoint (usually pickle)", CanRunCode, true},
	".safetensors": {"safetensors", DataOnly, false},
	".gguf":        {"GGUF", DataOnly, false},
	".ggml":        {"GGML", DataOnly, false},
	".onnx":        {"ONNX", DataOnly, false},
	".tflite":      {"TensorFlow Lite", DataOnly, false},
	".h5":          {"HDF5 / Keras model", CanRunCode, false},
	".hdf5":        {"HDF5 / Keras model", CanRunCode, false},
	".keras":       {"Keras model", CanRunCode, false},
	".mlmodel":     {"Core ML model", DataOnly, false},
	".npy":         {"NumPy array", DataOnly, false},
	".npz":         {"NumPy archive", Unclear, false},
}

// Candidate reports whether a path looks like a model file worth recording,
// and whether its contents should be read. Test data shipped inside Python
// libraries is left out: it is the library's, and there is a great deal of it.
func Candidate(p string) (recognised, readContents bool) {
	lower := strings.ToLower(p)
	base := path.Base(lower)
	k, ok := byExt[path.Ext(base)]
	switch {
	case ok:
	case base == "pytorch_model.bin" || base == "saved_model.pb":
		k = kind{pickle: base == "pytorch_model.bin"}
	default:
		return false, false
	}
	ext := path.Ext(base)
	dir := path.Base(path.Dir(lower))
	switch {
	case strings.Contains(lower, "/lib2to3/"):
		// Python's own grammar tables, part of the language.
		return false, false
	case strings.Contains("/"+lower, "/pkgs/") && strings.Contains(lower, "/info/test/"):
		// A conda package cache keeps each package's own test files.
		return false, false
	case ext == ".pth" && (dir == "site-packages" || dir == "dist-packages"):
		// Python path configuration files share the extension and are text.
		return false, false
	}
	if strings.Contains("/"+lower, "/site-packages/") || strings.Contains("/"+lower, "/dist-packages/") {
		// What a library ships inside itself is the library's. Arrays of
		// sample data are left out; anything in a format that can carry
		// code is kept unless it is plainly test or example material.
		if ext == ".npy" || ext == ".npz" {
			return false, false
		}
		for _, part := range []string{"/tests/", "/test/", "/testing/", "/_tests/", "/datasets/", "/examples/", "/sample_data/", "/mpl-data/"} {
			if strings.Contains(lower, part) {
				return false, false
			}
		}
	}
	return true, k.pickle || ext == ".npy"
}

// Describe classifies a file from its name, its size and, when given, its
// contents. data may be nil (not read) or only the first bytes.
func Describe(p string, size int64, data []byte, whole bool) File {
	base := strings.ToLower(path.Base(p))
	k, ok := byExt[path.Ext(base)]
	switch {
	case base == "pytorch_model.bin":
		k = kind{"PyTorch model (pickle)", CanRunCode, true}
	case base == "saved_model.pb":
		k = kind{"TensorFlow SavedModel", DataOnly, false}
	case !ok:
		k = kind{"model file", Unclear, false}
	}
	f := File{Path: p, Size: size, Format: k.format, Risk: k.risk}
	switch {
	case path.Ext(base) == ".npy":
		// A NumPy array of Python objects is stored as a pickle.
		if len(data) >= 10 && bytes.HasPrefix(data, []byte("\x93NUMPY")) {
			f.Inspected = true
			head := data[:min(len(data), 512)]
			if bytes.Contains(head, []byte("'descr': '|O'")) || bytes.Contains(head, []byte(`"descr": "|O"`)) {
				f.Format, f.Risk = "NumPy array of Python objects (pickle)", CanRunCode
				f.Note = "It stores Python objects, which are saved as a pickle."
			}
		}
		return f
	case path.Ext(base) == ".h5" || path.Ext(base) == ".hdf5" || path.Ext(base) == ".keras":
		f.Note = "A Keras model can carry custom code (a Lambda layer). Krino does not read inside this format."
		return f
	case !k.pickle:
		return f
	}
	if data == nil || !whole {
		if size > MaxInspect {
			f.Note = "It is too large for Krino to read, so what it would run when loaded was not checked."
		} else {
			f.Note = "Its contents were not read."
		}
		return f
	}
	streams, note := pickles(data)
	if len(streams) == 0 {
		f.Note = note
		return f
	}
	f.Inspected = true
	seenBad, seenOdd := map[string]bool{}, map[string]bool{}
	for _, s := range streams {
		imports, complete := Imports(s)
		if !complete {
			f.Note = "Part of it could not be followed, so the list of what it imports may be incomplete."
		}
		for _, im := range imports {
			// Older protocols call the built-in module by its old name.
			im.Module = strings.Replace(im.Module, "__builtin__", "builtins", 1)
			switch judge(im.Module, im.Name) {
			case dangerous:
				seenBad[im.Module+"."+im.Name] = true
			case unknown:
				seenOdd[im.Module+"."+im.Name] = true
			}
		}
	}
	f.Suspicious, f.Unrecognised = sorted(seenBad, 20), sorted(seenOdd, 20)
	if len(f.Suspicious) > 0 {
		f.Risk = RunsCommands
	}
	return f
}

func sorted(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// pickles returns the pickle streams in a file: the file itself, or, for
// the PyTorch archive layout, the .pkl entries inside the zip.
func pickles(data []byte) ([][]byte, string) {
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, "It looks like an archive but could not be opened."
		}
		var out [][]byte
		for _, f := range zr.File {
			if !strings.HasSuffix(f.Name, ".pkl") || f.UncompressedSize64 > 64<<20 || len(out) >= 32 {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, err := io.ReadAll(io.LimitReader(rc, 64<<20+1))
			_ = rc.Close()
			if err == nil && len(b) <= 64<<20 {
				out = append(out, b)
			}
		}
		if len(out) == 0 {
			return nil, "It is an archive with no pickle inside that Krino could read."
		}
		return out, ""
	}
	// A pickle starts with a protocol marker, or directly with an opcode
	// for the oldest protocols. Compressed joblib files start otherwise.
	if len(data) >= 2 && (data[0] == 0x80 && data[1] <= 5 || strings.IndexByte("(]}cN", data[0]) >= 0) {
		return [][]byte{data}, ""
	}
	return nil, "It is compressed or in a layout Krino does not read, so what it would run when loaded was not checked."
}

// Import is one thing a pickle asks the loader to import.
type Import struct{ Module, Name string }

// Imports walks a pickle and returns what it would import. complete is
// false when the stream could not be followed to its end.
//
// Only the instructions that name code are interpreted. The rest are
// stepped over by their length, and strings are remembered because the
// newer instruction that imports takes the names from the stack.
func Imports(data []byte) (out []Import, complete bool) {
	var stack []string // the text of the top values; "" for anything that is not text
	memo := map[uint32]string{}
	push := func(s string) {
		if len(stack) > 4096 {
			stack = stack[1:]
		}
		stack = append(stack, s)
	}
	pop := func() string {
		if len(stack) == 0 {
			return ""
		}
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return s
	}
	seen := map[Import]bool{}
	add := func(module, name string) {
		im := Import{clean(module), clean(name)}
		if im.Module != "" && !seen[im] && len(out) < 10000 {
			seen[im] = true
			out = append(out, im)
		}
	}
	i := 0
	need := func(n int) bool { return n >= 0 && i+n <= len(data) }
	line := func() (string, bool) {
		j := bytes.IndexByte(data[i:], '\n')
		if j < 0 {
			return "", false
		}
		s := string(data[i : i+j])
		i += j + 1
		return s, true
	}
	sized := func(width int) ([]byte, bool) {
		if !need(width) {
			return nil, false
		}
		var n uint64
		switch width {
		case 1:
			n = uint64(data[i])
		case 4:
			n = uint64(binary.LittleEndian.Uint32(data[i:]))
		case 8:
			n = binary.LittleEndian.Uint64(data[i:])
		}
		i += width
		rest := len(data) - i
		if rest < 0 || n > uint64(rest) {
			return nil, false
		}
		b := data[i : i+int(n)]
		i += int(n)
		return b, true
	}
	for i < len(data) {
		op := data[i]
		i++
		switch op {
		case '.': // STOP
			return out, true
		case 0x80: // PROTO
			if !need(1) {
				return out, false
			}
			i++
		case 0x95: // FRAME
			if !need(8) {
				return out, false
			}
			i += 8
		case 'c': // GLOBAL module\nname\n
			m, ok1 := line()
			n, ok2 := line()
			if !ok1 || !ok2 {
				return out, false
			}
			add(m, n)
			push("")
		case 0x93: // STACK_GLOBAL
			n, m := pop(), pop()
			add(m, n)
			push("")
		case 'i': // INST module\nname\n
			m, ok1 := line()
			n, ok2 := line()
			if !ok1 || !ok2 {
				return out, false
			}
			add(m, n)
			push("")
		case 0x8c: // SHORT_BINUNICODE
			b, ok := sized(1)
			if !ok {
				return out, false
			}
			push(string(b))
		case 'X', 0x8d: // BINUNICODE, BINUNICODE8
			w := 4
			if op == 0x8d {
				w = 8
			}
			b, ok := sized(w)
			if !ok {
				return out, false
			}
			if len(b) <= 512 {
				push(string(b))
			} else {
				push("")
			}
		case 'U', 'C': // SHORT_BINSTRING, SHORT_BINBYTES
			b, ok := sized(1)
			if !ok {
				return out, false
			}
			if op == 'U' {
				push(string(b))
			} else {
				push("")
			}
		case 'T', 'B': // BINSTRING, BINBYTES
			b, ok := sized(4)
			if !ok {
				return out, false
			}
			if op == 'T' && len(b) <= 512 {
				push(string(b))
			} else {
				push("")
			}
		case 0x8e, 0x96: // BINBYTES8, BYTEARRAY8
			if _, ok := sized(8); !ok {
				return out, false
			}
			push("")
		case 'S', 'V': // STRING, UNICODE (a line)
			s, ok := line()
			if !ok {
				return out, false
			}
			push(strings.Trim(s, `'"`))
		case 'I', 'L', 'F': // INT, LONG, FLOAT (a line)
			if _, ok := line(); !ok {
				return out, false
			}
			push("")
		case 'P': // PERSID (a line)
			if _, ok := line(); !ok {
				return out, false
			}
			push("")
		case 'p': // PUT (a line)
			s, ok := line()
			if !ok {
				return out, false
			}
			memo[key(s)] = top(stack)
		case 'g': // GET (a line)
			s, ok := line()
			if !ok {
				return out, false
			}
			push(memo[key(s)])
		case 'q': // BINPUT
			if !need(1) {
				return out, false
			}
			memo[uint32(data[i])] = top(stack)
			i++
		case 'r': // LONG_BINPUT
			if !need(4) {
				return out, false
			}
			memo[binary.LittleEndian.Uint32(data[i:])] = top(stack)
			i += 4
		case 0x94: // MEMOIZE
			// The next free slot. A memo cannot outgrow the file it
			// came from, which is far below this bound.
			next := len(memo)
			if next < 0 || next > math.MaxInt32 {
				return out, false
			}
			memo[uint32(next)] = top(stack)
		case 'h': // BINGET
			if !need(1) {
				return out, false
			}
			push(memo[uint32(data[i])])
			i++
		case 'j': // LONG_BINGET
			if !need(4) {
				return out, false
			}
			push(memo[binary.LittleEndian.Uint32(data[i:])])
			i += 4
		case 'K': // BININT1
			if !need(1) {
				return out, false
			}
			i++
			push("")
		case 'M': // BININT2
			if !need(2) {
				return out, false
			}
			i += 2
			push("")
		case 'J': // BININT
			if !need(4) {
				return out, false
			}
			i += 4
			push("")
		case 'G': // BINFLOAT
			if !need(8) {
				return out, false
			}
			i += 8
			push("")
		case 0x8a: // LONG1
			if _, ok := sized(1); !ok {
				return out, false
			}
			push("")
		case 0x8b: // LONG4
			if _, ok := sized(4); !ok {
				return out, false
			}
			push("")
		case 0x82: // EXT1
			if !need(1) {
				return out, false
			}
			i++
			push("")
		case 0x83: // EXT2
			if !need(2) {
				return out, false
			}
			i += 2
			push("")
		case 0x84: // EXT4
			if !need(4) {
				return out, false
			}
			i += 4
			push("")
		case 'N', 0x88, 0x89, ']', ')', '}', 0x8f, 0x98: // NONE, NEWTRUE, NEWFALSE, EMPTY_LIST, EMPTY_TUPLE, EMPTY_DICT, EMPTY_SET, NEXT_BUFFER
			push("")
		case '0': // POP
			pop()
		case '2': // DUP
			push(top(stack))
		case '(', '1', 'a', 'e', 'b', 's', 'u', 0x90, 0x97: // MARK, POP_MARK, APPEND, APPENDS, BUILD, SETITEM, SETITEMS, ADDITEMS, READONLY_BUFFER
			// These rearrange values Krino does not track.
		case 'R', 'o', 0x81, 0x92, 't', 'l', 'd', 0x91, 0x85, 0x86, 0x87, 'Q':
			// REDUCE, OBJ, NEWOBJ, NEWOBJ_EX, TUPLE, LIST, DICT, FROZENSET,
			// TUPLE1-3, BINPERSID: the result is a value, not text.
			push("")
		default:
			return out, false
		}
	}
	return out, false
}

func top(stack []string) string {
	if len(stack) == 0 {
		return ""
	}
	return stack[len(stack)-1]
}

func key(s string) uint32 {
	var n uint32
	for _, c := range strings.TrimSpace(s) {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + uint32(c-'0')
	}
	return n
}

// clean keeps an import name printable and short: it comes from the file.
func clean(s string) string {
	if len(s) > 120 {
		s = s[:120]
	}
	return strings.Map(func(r rune) rune {
		if r == '.' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return -1
	}, s)
}

type verdict int

const (
	expected verdict = iota
	unknown
	dangerous
)

// dangerousModules are imports with no business in a model file: they run
// programs, evaluate text, open connections or load more code.
var dangerousModules = map[string]bool{
	"os": true, "posix": true, "nt": true, "subprocess": true, "sys": true, "runpy": true, "pty": true, "socket": true,
	"shutil": true, "importlib": true, "webbrowser": true, "ctypes": true, "pip": true, "requests": true, "urllib": true,
	"http": true, "ftplib": true, "smtplib": true, "telnetlib": true, "multiprocessing": true, "code": true, "codeop": true,
	"commands": true, "pickle": true, "_pickle": true, "cPickle": true, "marshal": true, "bdb": true, "pdb": true, "timeit": true,
	"zipimport": true, "platform": true, "asyncio": true, "threading": true, "signal": true, "tempfile": true, "glob": true,
	"operator": true, "functools": true, "types": true, "inspect": true, "builtins.eval": true, "builtins.exec": true,
	"builtins.compile": true, "builtins.open": true, "builtins.__import__": true, "builtins.getattr": true, "builtins.setattr": true,
	"builtins.delattr": true, "builtins.globals": true, "builtins.locals": true, "builtins.vars": true, "builtins.input": true,
	"builtins.breakpoint": true, "builtins.memoryview": true, "torch.hub": true, "numpy.testing": true, "IPython": true, "paramiko": true,
}

// expectedModules are what real model files import to rebuild themselves.
var expectedModules = map[string]bool{
	"torch": true, "numpy": true, "collections": true, "_codecs": true, "copyreg": true, "copy_reg": true, "sklearn": true, "scipy": true,
	"pandas": true, "joblib": true, "xgboost": true, "lightgbm": true, "catboost": true, "transformers": true, "tokenizers": true,
	"datetime": true, "pathlib": true, "typing": true, "argparse": true, "fractions": true, "decimal": true, "uuid": true, "enum": true,
	"array": true, "dataclasses": true, "re": true, "numbers": true, "ordereddict": true, "pytorch_lightning": true, "lightning": true,
	"lightning_fabric": true, "torchvision": true, "torchaudio": true, "tensorflow": true, "keras": true, "omegaconf": true, "fastai": true,
	"sentence_transformers": true, "diffusers": true, "timm": true, "ultralytics": true, "yolov5": true, "models": true, "_io": true,
	"pytz": true, "dateutil": true, "zoneinfo": true, "threadpoolctl": true, "spacy": true, "thinc": true, "gensim": true, "nltk": true,
}

func judge(module, name string) verdict {
	module = strings.Replace(module, "__builtin__", "builtins", 1)
	rootName, _, _ := strings.Cut(module, ".")
	two := module
	if parts := strings.SplitN(module, ".", 3); len(parts) >= 2 {
		two = parts[0] + "." + parts[1]
	}
	switch {
	case module == "builtins":
		if dangerousModules["builtins."+name] {
			return dangerous
		}
		return expected
	case dangerousModules[two] || dangerousModules[rootName]:
		// functools.partial and operator.* are how a harmless-looking
		// file reaches a dangerous call; in a model file they are treated
		// as such, with one everyday exception.
		if module == "functools" && name == "partial" || module == "types" && name == "SimpleNamespace" || module == "threading" && name == "local" {
			return unknown
		}
		return dangerous
	case expectedModules[rootName]:
		return expected
	}
	return unknown
}
