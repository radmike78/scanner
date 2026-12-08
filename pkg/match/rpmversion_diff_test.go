package match

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestRPMVercmpAgainstRPM compares with rpm's own library: set
// KRINO_RPMVERCMP_CASES to a file of "a b result" lines produced by
// rpm.vercmp.
func TestRPMVercmpAgainstRPM(t *testing.T) {
	path := os.Getenv("KRINO_RPMVERCMP_CASES")
	if path == "" {
		t.Skip("set KRINO_RPMVERCMP_CASES")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) != 3 {
			continue
		}
		want, _ := strconv.Atoi(fs[2])
		if got := rpmvercmp(fs[0], fs[1]); got != want {
			t.Errorf("rpmvercmp(%q, %q) = %d, rpm says %d", fs[0], fs[1], got, want)
		}
		n++
	}
	t.Logf("%d pairs agree with rpm", n)
}
