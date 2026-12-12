package verify

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// SaveSummary persists only fields needed for the local plan. The full result
// includes untrusted logs, command output and potentially private build input.
func SaveSummary(dir string, r *Result) error {
	if r == nil || r.EvidenceID == "" || r.FindingID == "" {
		return errors.New("missing verification identity")
	}
	summary := struct {
		ID       string  `json:"evidence_id"`
		Finding  string  `json:"finding_id"`
		Verdict  Verdict `json:"verdict"`
		Headline string  `json:"headline"`
	}{r.EvidenceID, r.FindingID, r.Verdict, r.Headline}
	raw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(filepath.Join(dir, "result.json"), raw)
}

// Replace the directory entry atomically. Never truncate a pre-existing link
// or reuse a world-readable destination mode.
func writePrivate(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".krino-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	closeErr := tmp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}
