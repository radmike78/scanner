package report

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSyftFileImportAndReview(t *testing.T) {
	h := strings.Repeat("a", 64)
	id := "sha256:" + h
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	docs := map[string][]byte{
		"syft":      fmt.Appendf(nil, `{"schema":{"version":"16.1.13"},"descriptor":{"name":"syft","version":"1.57.2"},"source":{"type":"file","name":"test.whl","version":"%s","metadata":{"digests":[{"algorithm":"sha256","value":"%s"}]}},"artifacts":[{"name":"demo","purl":"pkg:pypi/demo@2","version":"2","id":"abc","licenses":[{"value":"MIT"}]}]}`, id, h),
		"spdx":      fmt.Appendf(nil, `{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","creationInfo":{"creators":["Tool: syft-1.57.2"]},"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"root"}],"packages":[{"name":"test.whl","primaryPackagePurpose":"FILE","versionInfo":"%s","SPDXID":"root","checksums":[{"algorithm":"SHA256","checksumValue":"%s"}]},{"name":"demo","SPDXID":"pkg","versionInfo":"2","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/demo@2"}]}]}`, id, h),
		"cyclonedx": fmt.Appendf(nil, `{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"tools":{"components":[{"name":"syft","version":"1.57.2"}]},"component":{"name":"test.whl","version":"%s","type":"file","bom-ref":"root"}},"components":[{"type":"library","name":"demo","bom-ref":"ref","version":"2","purl":"pkg:pypi/demo@2"}]}`, id),
	}
	old, err := FileSet(id, "demo", at, docs)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadFiles(old)
	if err != nil || got.Inventory.Gaps != 0 || got.Inventory.Packages[0].Licenses[0] != "MIT" || !bytes.Equal(docs["syft"], got.Documents["syft"]) {
		t.Fatal(got, err)
	}
	for key, doc := range docs {
		docs[key] = bytes.Replace(doc, []byte(h), []byte(strings.Repeat("f", 64)), 1)
		if _, err := FileSet(id, "demo", at, docs); err == nil {
			t.Fatal("digest substitution", key)
		}
		docs[key] = bytes.Replace(doc, []byte("pkg:pypi/demo@2"), []byte("pkg:pypi/other@2"), 1)
		if _, err := FileSet(id, "demo", at, docs); err == nil {
			t.Fatal("package substitution", key)
		}
		docs[key] = doc
	}
	var d resultDocument
	if err = json.Unmarshal(old, &d); err != nil {
		t.Fatal(err)
	}
	marshal := func() []byte {
		b, e := json.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	asset := &d.Assets[0]
	asset.InventoryAt = at
	d.Captured = at.Add(time.Hour)
	asset.Runs = []resultRun{{Engine: "krino", Version: "1", Lineage: "review", Feed: strings.Repeat("d", 64), Status: "partial",
		Report: jsontext.Value(fmt.Sprintf(`{"asset":"%s","observations":[{"advisory":"demo","component":"abc","installed":"2","proposal":"demo=3"}]}`, id))}}
	updated := marshal()
	p, err := ReassessFiles(old, updated, d.Captured)
	if err != nil || len(p.Findings) != 1 || len(p.History.Added) != 1 || p.Totals.Gaps != 4 || len(p.Actions) != 1 {
		t.Fatalf("expected one new partial observation %v %+v", err, p)
	}
	for _, now := range []time.Time{at, d.Captured.Add(24 * time.Hour)} {
		if _, err = ReassessFiles(old, updated, now); err == nil {
			t.Fatal("review time")
		}
	}
	if _, err = ReassessFiles(updated, updated, d.Captured); err == nil {
		t.Fatal("replay")
	}
	asset.Runs[0].Status = "complete"
	if _, err = ReadFiles(marshal()); err == nil {
		t.Fatal("elevated coverage")
	}
	asset.Runs[0].Status = "partial"
	asset.App = "other"
	if _, err = ReassessFiles(old, marshal(), d.Captured); err == nil {
		t.Fatal("cross application")
	}
	asset.App = "demo"
	d.Captured = d.Captured.Add(time.Hour)
	if _, err = ReassessFiles(updated, marshal(), d.Captured); err == nil {
		t.Fatal("unchanged feed")
	}
	asset.Runs[0].Feed = strings.Repeat("e", 64)
	asset.Runs[0].Report = fmt.Appendf(nil, `{"asset":"%s","observations":[]}`, id)
	next, err := ReassessFiles(updated, marshal(), d.Captured)
	if err != nil || len(next.History.Absent) != 1 || next.Totals.Gaps != 4 || next.Review != nil {
		t.Fatal("absence should remain inconclusive", err)
	}
}
