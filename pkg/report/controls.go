package report

import (
	"crypto/sha256"
	"fmt"
	"io"

	"github.com/radmike78/scanner/pkg/control"
)

// AttachControls appends claims for one exact target. Validation of the
// resulting snapshot also rejects duplicate controls and existing conflicts.
func AttachControls(base, input io.Reader, format, id string) ([]byte, error) {
	s, _, err := readSnapshot(base, false)
	if err != nil {
		return nil, err
	}
	if _, err = s.assess(""); err != nil {
		return nil, err
	}
	raw, err := boundedRead(input, maxSnapshotBytes)
	if err != nil {
		return nil, control.Invalid
	}
	var claims []control.Claim
	if format == "oscal" || format == "poam" {
		claims, err = control.ParseOSCAL(raw, format, id)
	} else {
		claims, err = control.Parse(raw, format, id)
	}
	if err != nil {
		return nil, err
	}
	for i := range s.Assets {
		w := &s.Assets[i]
		if w.ID != id {
			continue
		}
		if w.Posture == nil {
			w.Posture = &Posture{}
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(raw))
		for _, c := range claims {
			w.Posture.Controls = append(w.Posture.Controls, ControlEvidence{Framework: c.Framework, ID: c.ID, Method: c.Method, Result: c.Result, Digest: digest})
		}
		return encodeEnriched(s)
	}
	return nil, control.Invalid
}
