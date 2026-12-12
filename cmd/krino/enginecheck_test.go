package main

import (
	"io"
	"strings"
	"testing"
)

func TestEngineCheckRejectsTargets(t *testing.T) {
	for _, args := range [][]string{{"scan"}, {"--tools-dir", "relative"}, {"--parallel", "9"}, {"--timeout", "-1s"}, {"--rounds", "0"}, {"--tools-dir", t.TempDir(), "--", "version"}} {
		var out strings.Builder
		if engineCheck(&out, io.Discard, args) == nil || out.Len() != 0 {
			t.Fatal("accepted arguments outside startup scope")
		}
	}
}
