package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestDashboardWithholdsApproval(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d, "failed.json")
	raw := `{"request":"` + strings.Repeat("a", 64) + `","state":"quarantined","guest":{"apply":{"stage":"<script>alert(1)</script>"}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	args := []string{"--observations", path, "--format", "dashboard"}
	if qualifyGuest(&output, args) == nil || !strings.Contains(output.String(), "On hold") || !strings.Contains(output.String(), "&lt;script&gt;") || strings.Contains(output.String(), "<script>") {
		t.Fatal("missing hold or unescaped output")
	}
	for _, more := range [][]string{{"--profile", path}, {"--evidence", d}, {"--format", "invalid"}} {
		output.Reset()
		if qualifyGuest(&output, append(args, more...)) == nil || output.Len() > 0 {
			t.Fatal("ambiguous input accepted")
		}
	}
}
