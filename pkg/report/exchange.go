package report

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"time"
)

// The transport has no URLs or instructions. The pinned custodian authorizes
// staging specific catalogs together with a particular research revision.
// It cannot approve a change to the consumer's active intelligence.
type catalogExchange struct {
	Research  []byte `json:"research"`
	Grant     []byte `json:"grant"`
	Public    string `json:"public_pem"`
	Signature []byte `json:"signature"`
}
type catalogGrant struct {
	Schema   string    `json:"schema"`
	Research string    `json:"research_sha256"`
	KEV      string    `json:"kev_sha256"`
	EPSS     string    `json:"epss_sha256"`
	Issued   time.Time `json:"issued"`
	Expires  time.Time `json:"expires"`
}

// OpenCatalogExchange authenticates the entire input before any acquisition.
func OpenCatalogExchange(in io.Reader, custodian, expected string, now time.Time) (io.Reader, string, string, error) {
	raw, err := boundedRead(in, 22<<20)
	var packet catalogExchange
	strict := json.RejectUnknownMembers(true)
	if err != nil || !validDigest(custodian) || !validDigest(expected) || checkComplexity(raw) != nil || json.Unmarshal(raw, &packet, strict) != nil ||
		len(packet.Research) > 16<<20 || contextHash(packet.Research) != expected {
		return nil, "", "", errResearch
	}
	doc, signer, err := authenticate(bytes.NewReader(packet.Grant), bytes.NewReader(packet.Signature), bytes.NewBufferString(packet.Public), 2048)
	var g catalogGrant
	if err != nil || signer != custodian || checkComplexity(doc) != nil || json.Unmarshal(doc, &g, strict) != nil || g.Schema != "krino.catalog-grant/v1" ||
		g.Research != expected || !validDigest(g.KEV) || !validDigest(g.EPSS) || g.KEV == g.EPSS || g.Issued.IsZero() || now.Before(g.Issued) || !now.Before(g.Expires) || g.Expires.Sub(g.Issued) > time.Hour {
		return nil, "", "", errResearch
	}
	research, err := parseResearch(packet.Research, signer, expected, now)
	if err != nil || research.Retrieved.After(g.Issued) || g.Expires.After(research.Expires) || research.KEV != nil || research.EPSS != nil {
		return nil, "", "", errResearch
	}
	return bytes.NewReader(packet.Research), g.KEV, g.EPSS, nil
}
