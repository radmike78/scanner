// Package bundle is the interchange format between scan stages.
//
// Inventory, runtime observation and matching happen in different places and at
// different cadences: an image is scanned once when it is pushed, an agent
// reports continuously, and vulnerability data changes under both of them. A
// bundle is the snapshot those three views are joined over, which also makes
// the correlation and scoring stages testable without a cluster.
package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/runtimeevent"
)

type Bundle struct {
	Graph    asset.Graph          `json:"graph"`
	Batches  []runtimeevent.Batch `json:"batches,omitempty"`
	Findings []finding.Finding    `json:"findings,omitempty"`
	// Candidates describes the proposed fixed version for a finding, keyed by
	// finding.Key(). It is what turns "fixable in 3.0.7-19.el9" into a plan
	// with a compatibility verdict — see pkg/remediate.
	Candidates map[string]remediate.Candidate `json:"candidates,omitempty"`
	// Feeds is the state of the vulnerability data this scan was matched
	// against. It travels with the results so a report can state how current
	// they are, and so a scan can be reproduced against the same snapshots.
	Feeds []feed.State `json:"feeds,omitempty"`
}

// Load reads a bundle and validates the parts that correlation depends on.
func Load(path string) (*Bundle, error) {
	f, err := fileguard.Open(path, 256<<20, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

func Read(r io.Reader) (*Bundle, error) {
	var b Bundle
	limited := &io.LimitedReader{R: r, N: 256<<20 + 1}
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("decode bundle: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF || limited.N <= 0 {
		return nil, errors.New("trailing or oversized bundle")
	}
	for i := range b.Batches {
		if err := b.Batches[i].Validate(); err != nil {
			return nil, fmt.Errorf("batch %d: %w", i, err)
		}
	}
	return &b, nil
}

func (b *Bundle) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}
