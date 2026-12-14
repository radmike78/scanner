//go:build linux && amd64

package advisoryfixture

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/radmike78/scanner/pkg/collect"
)

func TestFixedArchive(t *testing.T) {
	if os.Getenv("KRINO_FIXED_PAIR") == "1" {
		t.Skip("tested directly by TestOfflinePair")
	}
	dir := t.TempDir()
	script, err := filepath.Abs("../../scripts/testdata/inert_images.py")
	must(t, err)
	cmd := exec.Command("python3", "-IB", script)
	cmd.Dir = dir
	must(t, cmd.Run())
	db := loadDB(t)
	for i, s := range samples {
		b, err := os.ReadFile(filepath.Join(dir, s.version+".tar"))
		must(t, err)
		a, _ := inventory(t, i, b)
		if len(db.Match(a)) != s.expected {
			t.Fatal("unexpected native image result")
		}
		for _, altered := range [][]byte{b[:1024], append(bytes.Clone(b), 1), bytes.Replace(b, []byte("minimist"), []byte("minimixx"), 1), bytes.Replace(b, []byte("RepoTags"), []byte("RepoName"), 1)} {
			if _, _, err := collect.OfflineImage(bytes.NewReader(altered), a.ID); err == nil {
				t.Fatal("accepted altered layout")
			}
		}
		if _, _, err := collect.OfflineImage(bytes.NewReader(b), fixedImages[1-i].manifest); err == nil {
			t.Fatal("wrong subject")
		}
	}
}
