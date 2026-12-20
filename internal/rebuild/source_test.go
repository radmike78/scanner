package rebuild

import (
	"archive/tar"
	"bytes"
	"testing"
)

func TestSourceBoundary(t *testing.T) {
	pack := func(typ byte, names ...string) []byte {
		t.Helper()
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for _, name := range names {
			h := tar.Header{Name: name, Mode: 0600, Typeflag: typ}
			if typ == tar.TypeReg {
				h.Size = 1
			} else {
				h.Linkname = "other.py"
			}
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if h.Size != 0 {
				if _, err := tw.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	for _, x := range [][3]string{{"Maven", "src/main/java/A.java", "A"}, {"npm", "lib/a.cjs", "lib/a.cjs"}, {"yarn", "lib/a.cjs", "lib/a.cjs"}, {"pnpm", "lib/a.cjs", "lib/a.cjs"}, {"pip", "src/a.py", "src/a.py"}} {
		good := pack(tar.TypeReg, x[1])
		src, argv, err := Sources(good, x[0], x[2])
		if err != nil || len(src) != 1 || len(argv) < 2 {
			t.Fatal(x)
		}
		for _, bad := range [][]byte{pack(tar.TypeSymlink, x[1]), pack(tar.TypeReg, x[1], x[1]), pack(tar.TypeReg, x[1], "../code.py"), pack(tar.TypeReg, x[1], ".env"), pack(tar.TypeReg, x[1], "node_modules/hook.js"), good[:len(good)-512], append(good, good...)} {
			if _, _, err := Sources(bad, x[0], x[2]); err == nil {
				t.Fatal("unsafe source", x)
			}
		}
	}
	if _, _, err := Sources(pack(tar.TypeReg, "a.py"), "pip", "b.py"); err == nil {
		t.Fatal("entry absent")
	}
}
