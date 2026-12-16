package supply

import (
	"archive/zip"
	"bytes"
	"os"
	"testing"
)

func TestBoundedInputs(t *testing.T) {
	for _, test := range []struct {
		name  string
		data  string
		valid bool
	}{
		{"package-lock.json", `{"name":"sample"}`, true},
		{"package-lock.json", `{"name":"a","name":"b"}`, false},
		{"package-lock.json", "[]", false}, {"package-lock.json", "", false},
		{"anything.tar", "data", false}, {"pkg.whl", "not zip", false},
	} {
		if (validate(test.name, []byte(test.data)) == nil) != test.valid {
			t.Fatalf("unexpected validation for %q", test.name)
		}
	}
	for _, tc := range []struct {
		name             string
		mode             os.FileMode
		size             int
		duplicate, valid bool
	}{
		{"pkg.dist-info/METADATA", 0600, 64, false, true},
		{"../file", 0600, 1, false, false}, {"/absolute", 0600, 1, false, false},
		{"file", 0600, 1, true, false}, {"link", os.ModeSymlink | 0600, 1, false, false},
		{"too-big", 0600, 16<<20 + 1, false, false},
	} {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for i := 0; i < 2; i++ {
			header := &zip.FileHeader{Name: tc.name, Method: zip.Deflate}
			header.SetMode(tc.mode)
			f, err := w.CreateHeader(header)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.Write(make([]byte, tc.size)); err != nil {
				t.Fatal(err)
			}
			if !tc.duplicate {
				break
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if (validate("pkg.whl", b.Bytes()) == nil) != tc.valid {
			t.Fatal(tc.name)
		}
	}
}
