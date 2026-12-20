package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func TestResearchDiffCLI(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "archive")
	if err := os.Mkdir(archive, 0700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(root, "research.pem")
	write(key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	put := func(at time.Time, ids ...string) string {
		var entries []any
		for _, id := range ids {
			raw := []byte(fmt.Sprintf(`{"cveMetadata":{"state":"PUBLISHED","cveId":%q,"datePublished":"2014-04-07T00:00:00Z","dateUpdated":"2025-10-22T00:05:38Z"}}`, id))
			entries = append(entries, map[string]any{"source": "cveawg.mitre.org", "record": raw})
		}
		doc, err := json.Marshal(map[string]any{"schema": "krino.research/v1", "retrieved": at, "expires": at.Add(time.Hour), "entries": entries})
		if err != nil {
			t.Fatal(err)
		}
		pin := fmt.Sprintf("%x", sha256.Sum256(doc))
		write(filepath.Join(archive, pin+".json"), doc)
		write(filepath.Join(archive, pin+".sig"), ed25519.Sign(priv, doc))
		return pin
	}
	const a = "CVE-2014-0160"
	const b = "CVE-2015-0001"
	now := time.Now().UTC().Add(-time.Second)
	baseline := put(now.Add(-time.Minute), a)
	next := put(now, a, b)
	last := put(now.Add(time.Millisecond), a)
	call := func(prior, candidate, anchor string, wantOutput, wantSuccess bool) report.ResearchDelta {
		t.Helper()
		var output bytes.Buffer
		err := researchDiff(&output, []string{"--prior", prior, "--next", candidate, "--directory", archive, "--key", anchor})
		var doc report.ResearchDelta
		if (err == nil) != wantSuccess || (output.Len() > 0) != wantOutput || wantOutput && json.Unmarshal(output.Bytes(), &doc) != nil {
			t.Fatalf("output %d error %v", output.Len(), err)
		}
		return doc
	}
	d := call(baseline, next, key, true, true)
	if len(d.Reassess) != 1 || d.Reassess[0] != b || d.Unchanged != 1 || d.Next != next {
		t.Fatal("wrong id set")
	}
	d = call(next, last, key, true, false)
	if len(d.Omitted) != 1 || d.Omitted[0] != "cve/"+b {
		t.Fatal("coverage loss")
	}
	call(next, baseline, key, false, false)
	call(strings.Repeat("..", 32), next, key, false, false)
	embedded := filepath.Join(archive, "untrusted.pem")
	write(embedded, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	call(baseline, next, embedded, false, false)
	write(filepath.Join(archive, next+".sig"), make([]byte, 64))
	call(baseline, next, key, false, false)
	if _, err := os.Lstat(filepath.Join(archive, "research.current")); !os.IsNotExist(err) {
		t.Fatal("unexpected activation")
	}
}
