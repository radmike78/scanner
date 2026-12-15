package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestLabModes(t *testing.T) {
	var out bytes.Buffer
	if err := rehearsal(&out, nil); err != nil || !strings.Contains(out.String(), `"execution":false`) {
		t.Fatal("default must be advisory")
	}
	for _, args := range [][]string{{"--mode", "autonomous"}, {"--state", "."}, {"--mode", "assisted"}, {"--mode", "assisted", "--state", ".", "--observations", "x"}, {"--mode", "assisted", "--state", ".", "--format", "execute"}, {"--observations", "/dev/null"}, {"--mode", "assisted", "--state", ".", "production"}} {
		out.Reset()
		if rehearsal(&out, args) == nil || out.Len() != 0 {
			t.Fatal("unsafe mode or data accepted", args)
		}
	}
}
