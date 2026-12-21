package platform

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResearchCacheRetainsOmittedFloors(t *testing.T) {
	root := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("research.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	var cache ResearchCache
	now := time.Now().UTC()
	step := func(minutes int, id, date string, want bool) {
		t.Helper()
		record := []byte(fmt.Sprintf(`{"cveMetadata":{"state":"PUBLISHED","cveId":%q,"datePublished":"2014-04-07T00:00:00Z","dateUpdated":%q}}`, id, date))
		entry := map[string]any{"source": "cveawg.mitre.org", "record": record}
		b, err := json.Marshal(map[string]any{"schema": "krino.research/v1", "retrieved": now.Add(-time.Duration(minutes) * time.Minute), "expires": now.Add(time.Hour), "entries": []any{entry}})
		if err != nil {
			t.Fatal(err)
		}
		pin := fmt.Sprintf("%x", sha256.Sum256(b))
		put(pin+".json", b)
		put(pin+".sig", ed25519.Sign(priv, b))
		put("research.current", []byte(pin+"\n"))
		index, notice := cache.Load(t.Context(), nil, root, now, false)
		if want && (index == nil || index.Digest != pin || notice != "") || !want && (index != nil || notice == "") {
			t.Fatal("unexpected rollback behavior")
		}
	}
	step(4, "CVE-2014-0160", "2025-09-01T00:00:00Z", true)
	step(3, "CVE-2015-0001", "2025-09-02T00:00:00Z", true)
	step(2, "CVE-2014-0160", "2025-08-01T00:00:00Z", false)
	step(1, "CVE-2014-0160", "2025-10-01T00:00:00Z", true)
	changes := cache.Transitions(cache.index.Digest)
	if len(changes) != 2 || len(changes[1].Reassess) != 2 || changes[1].Omitted != 1 || changes[0].Current != changes[1].Previous || len(cache.Transitions("unknown")) != 0 {
		t.Fatalf("wrong transitions %+v", changes)
	}
}
