package collect

import (
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"testing"
)

func TestRejectUnsafeLayerPaths(t *testing.T) {
	for _, p := range []string{"../etc/os-release", "a/../../etc/os-release", "/etc/os-release", "../.wh.etc", "etc/.wh...", "etc/.wh.", "etc/.wh.."} {
		l := rawLayer(t, entryT{name: p, body: []byte("x")})
		if _, err := walk([]v1.Layer{l}, DefaultMaxLayerBytes); err == nil {
			t.Errorf("accepted unsafe path %q", p)
		}
	}
}
func TestLayerBudgetAtBoundary(t *testing.T) {
	l := rawLayer(t, entryT{name: "etc/os-release", body: []byte("a")}, entryT{name: "extra", body: []byte("b")})
	for _, limit := range []int64{-1, 0, 512, 1024, 2048} {
		if _, err := walk([]v1.Layer{l}, limit); err == nil {
			t.Errorf("silently accepted truncated layer with budget %d", limit)
		}
	}
	if _, err := walk([]v1.Layer{l}, 3072); err != nil {
		t.Error(err)
	}
}

func TestCompressedLayerOverBudget(t *testing.T) {
	l := rawLayer(t, entryT{name: "etc/os-release", body: make([]byte, 1<<20)})
	if v, err := walk([]v1.Layer{l}, 4096); err == nil || v != nil {
		t.Fatal("accepted over-budget content")
	}
}
