package main

import (
	"bytes"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

var hexDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// One immutable public index per processor. Paths and trust anchors are
// administrator-owned. No request can select a key, origin, revision or file.
type researchCache struct {
	mu       sync.Mutex
	index    *report.Research
	key, sig []byte
}

func (c *researchCache) attach(dir string, p *report.Portfolio, now time.Time) {
	p.ResearchNotice = "No approved public research loaded. Review imported and signed evidence."
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	read := peerReader(root)
	c.mu.Lock()
	defer c.mu.Unlock()
	pin, err := read("research.current", 65)
	if os.IsNotExist(err) {
		return
	}
	p.ResearchNotice = "Public research unavailable, outdated or inconsistent. Refresh the approved revision."
	if err != nil || len(pin) != 65 || pin[64] != '\n' {
		return
	}
	digest := string(pin[:64])
	if !hexDigest.MatchString(digest) {
		return
	}
	key, err := read("research.pem", 4096)
	if err != nil {
		return
	}
	sig, err := read(digest+".sig", 64)
	if err != nil {
		return
	}
	if c.index == nil || c.index.Digest != digest || !bytes.Equal(key, c.key) || !bytes.Equal(sig, c.sig) {
		doc, err := read(digest+".json", 16<<20)
		if err != nil {
			return
		}
		candidate, err := report.VerifyResearch(bytes.NewReader(doc), bytes.NewReader(sig), bytes.NewReader(key), digest, now)
		if err != nil {
			return
		}
		if old := c.index; old != nil && old.Digest != digest {
			if !candidate.Retrieved.After(old.Retrieved) {
				return
			}
			for id, r := range candidate.Records {
				if prev, ok := old.Records[id]; ok && (r.Updated.Before(prev.Updated) || r.Modified.Before(prev.Modified)) {
					return
				}
			}
		}
		c.index, c.key, c.sig = candidate, key, sig
	}
	p.AttachResearch(c.index, now)
	if p.Research != nil {
		p.ResearchNotice = ""
	}
}
