package modelfile

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(fixtures[name])
	if err != nil || len(b) == 0 {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return b
}

func has(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// A pickle is a program. What matters is what it would import when loaded,
// and that is read without loading it, in every protocol Python writes.
func TestWhatAPickleWouldRunIsReadWithoutRunningIt(t *testing.T) {
	for proto := 0; proto <= 5; proto++ {
		good := Describe("models/weights.pkl", 100, fixture(t, fmt.Sprintf("benign%d", proto)), true)
		if !good.Inspected || good.Risk != CanRunCode || len(good.Suspicious) != 0 || len(good.Unrecognised) != 0 {
			t.Errorf("protocol %d, harmless pickle: %+v", proto, good)
		}
		bad := Describe("models/weights.pkl", 100, fixture(t, fmt.Sprintf("system%d", proto)), true)
		// os.system pickles as posix.system on Linux.
		if !bad.Inspected || bad.Risk != RunsCommands || !(has(bad.Suspicious, "posix.system") || has(bad.Suspicious, "os.system")) {
			t.Errorf("protocol %d, pickle that runs a command: %+v", proto, bad)
		}
	}
	if f := Describe("m.pt", 1, fixture(t, "popen4"), true); f.Risk != RunsCommands || !has(f.Suspicious, "subprocess.Popen") {
		t.Errorf("subprocess: %+v", f)
	}
	if f := Describe("m.joblib", 1, fixture(t, "eval2"), true); f.Risk != RunsCommands || !has(f.Suspicious, "builtins.eval") {
		t.Errorf("eval: %+v", f)
	}
	// The newer PyTorch layout is a zip with the pickle inside.
	if f := Describe("pytorch_model.bin", 1, fixture(t, "torchzip_system"), true); f.Risk != RunsCommands || !f.Inspected {
		t.Errorf("torch archive that runs a command: %+v", f)
	}
	if f := Describe("model.pth", 1, fixture(t, "torchzip_benign"), true); f.Risk != CanRunCode || !f.Inspected || len(f.Suspicious) != 0 {
		t.Errorf("harmless torch archive: %+v", f)
	}
	// A file cut short is reported as not fully followed, never as clean.
	if f := Describe("m.pkl", 1, fixture(t, "truncated"), true); !strings.Contains(f.Note, "incomplete") {
		t.Errorf("truncated: %+v", f)
	}
	// Not read is not the same as nothing found.
	if f := Describe("big.pt", MaxInspect+1, nil, false); f.Inspected || f.Risk != CanRunCode || !strings.Contains(f.Note, "too large") {
		t.Errorf("too large: %+v", f)
	}
	if f := Describe("z.joblib", 10, []byte("\x78\x9ccompressed"), true); f.Inspected || f.Risk != CanRunCode || !strings.Contains(f.Note, "not checked") {
		t.Errorf("compressed: %+v", f)
	}
	// Garbage does not crash the reader or pass as clean.
	for _, junk := range [][]byte{{0x80, 0x04, 0x95}, {0x80, 0x02, 'c'}, {0x80, 0x04, 0x8c, 0xff, 'a'}, []byte("\x80\x04X\xff\xff\xff\xffab"), {0x80, 0x05, 0xfe}} {
		if _, complete := Imports(junk); complete {
			t.Errorf("garbage %v was followed to an end", junk)
		}
	}
}

func TestFormatsAreSortedByWhetherLoadingCanRunCode(t *testing.T) {
	for name, want := range map[string]Risk{
		"a/model.safetensors": DataOnly, "llama-2-7b.Q4_K_M.gguf": DataOnly, "m.onnx": DataOnly, "m.tflite": DataOnly,
		"saved_model.pb": DataOnly, "m.h5": CanRunCode, "m.keras": CanRunCode, "weights.npz": Unclear, "arr.npy": DataOnly,
		"m.pt": CanRunCode, "m.ckpt": CanRunCode, "pytorch_model.bin": CanRunCode,
	} {
		ok, _ := Candidate(name)
		if f := Describe(name, 10, nil, false); !ok || f.Risk != want || f.Format == "" {
			t.Errorf("%s: recognised %v, %+v, want %s", name, ok, f, want)
		}
	}
	for _, name := range []string{"app/model.py", "data.bin", "notes.txt", "x.pb", "model.json",
		"usr/local/lib/python3.10/lib2to3/Grammar3.10.13.final.0.pickle", "usr/local/lib/python3.10/site-packages/distutils-precedence.pth",
		"usr/lib/python3/dist-packages/matplotlib/mpl-data/sample_data/goog.npz", "usr/local/lib/python3.10/site-packages/scipy/stats/_sobol.npz",
		"usr/lib/python3/site-packages/sklearn/datasets/data/x.pkl", "usr/lib/python3.11/site-packages/numpy/core/tests/data/a.npy"} {
		if ok, _ := Candidate(name); ok {
			t.Errorf("%s was taken for a model file", name)
		}
	}
	// A model a library bundles in a format that can carry code is still listed.
	if ok, read := Candidate("usr/lib/python3/site-packages/acme_nlp/models/tagger.pkl"); !ok || !read {
		t.Error("a pickle bundled inside a library was left out")
	}
	if ok, _ := Candidate("opt/app/weights/encoder.pth"); !ok {
		t.Error("a PyTorch file outside site-packages was left out")
	}
	if _, read := Candidate("m.safetensors"); read {
		t.Error("a data-only file would be read")
	}
	if _, read := Candidate("m.pt"); !read {
		t.Error("a pickle would not be read")
	}
	// A NumPy array of Python objects is a pickle underneath.
	obj := []byte("\x93NUMPY\x01\x00v\x00{'descr': '|O', 'fortran_order': False, 'shape': (3,), }")
	if f := Describe("x.npy", 200, obj, false); f.Risk != CanRunCode || !f.Inspected {
		t.Errorf("object array: %+v", f)
	}
	plain := []byte("\x93NUMPY\x01\x00v\x00{'descr': '<f8', 'fortran_order': False, 'shape': (3,), }")
	if f := Describe("x.npy", 200, plain, false); f.Risk != DataOnly {
		t.Errorf("number array: %+v", f)
	}
	for im, want := range map[[2]string]verdict{
		{"os", "system"}: dangerous, {"posix", "system"}: dangerous, {"subprocess", "run"}: dangerous, {"builtins", "eval"}: dangerous,
		{"__builtin__", "exec"}: dangerous, {"builtins", "set"}: expected, {"torch._utils", "_rebuild_tensor_v2"}: expected,
		{"collections", "OrderedDict"}: expected, {"numpy.core.multiarray", "_reconstruct"}: expected, {"torch.hub", "load"}: dangerous,
		{"urllib.request", "urlopen"}: dangerous, {"mycompany.models", "Net"}: unknown, {"functools", "partial"}: unknown,
		{"operator", "attrgetter"}: dangerous, {"numpy.testing._private.utils", "runstring"}: dangerous,
	} {
		if got := judge(im[0], im[1]); got != want {
			t.Errorf("%s.%s = %d, want %d", im[0], im[1], got, want)
		}
	}
}
