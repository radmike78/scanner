package main

import (
	"bytes"
	"testing"

	"github.com/radmike78/scanner/internal/automation"
)

func TestPreflightEncoding(t *testing.T) {
	for _, checks := range [][]string{nil, {"scope"}} {
		r := automation.Receipt{State: "failed", Checks: checks}
		stored, err := r.Encode()
		if err != nil {
			t.Fatal(err)
		}
		var stdout bytes.Buffer
		if err = writeReceipt(&stdout, r); err != nil || !bytes.Equal(bytes.TrimSpace(stdout.Bytes()), stored) || !bytes.Contains(stored, []byte(`"checks":[`)) {
			t.Fatal("inconsistent preflight evidence", err)
		}
	}
}
