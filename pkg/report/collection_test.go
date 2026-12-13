package report

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

const baseInventory = `{"schema":"krino.snapshot/v1","captured_at":"2026-12-13T00:00:00Z","assets":[
{"id":"a","kind":"kubernetes","application":"One","expected":["runtime"],"runs":[]},
{"id":"b","kind":"openshift","application":"Two","expected":["runtime"],"runs":[]},
{"id":"c","kind":"vm","application":"One","expected":["native"],"runs":[]},
{"id":"d","kind":"ai","application":"One","expected":["native"],"runs":[]}]}`
const podRecord = `{"cluster":"east","object":{"kind":"Pod","apiVersion":"v1","metadata":{"uid":"p","namespace":"accounts","creationTimestamp":"2026-12-12T00:00:00Z"},"spec":{"containers":[{"image":"local:v1","env":[{"value":"private-value"}]}],"ephemeralContainers":[{"image":"local:v2","securityContext":{"privileged":true}}]}},"falco":[{"time":"2026-12-12T10:00:00Z","priority":"Alert","rule":"demo","output":"private-command","output_fields":{"k8s.pod.uid":"p","k8s.ns.name":"accounts","k8s.cluster.name":"east"}}]}`
const guestRecord = `{"platform":"vmware","source":"vcenter","id":"vm-1","object":{"vm":"vm-1","name":"private-guest"},"os":"windows","release":"2022","advisory":"vendor-note","installed":[{"name":"KB1","version":"1"}],"required":[{"name":"KB2","version":"1"}]}`
const aiRecord = `{"accelerators":[{"model":"A","driver":"1","cuda":"12"},{"model":"B"}],"public":true,"authentication":false,"tls":false,"cyclonedx":{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"u","name":"private-component","version":"2"}]},"models":[{"name":"m","format":"pickle","sha256":"HASH","statement":{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"m","digest":{"sha256":"HASH"}}],"predicate":{"buildDefinition":{"internalParameters":"private-settings"}}}}]}`

func collectionInput() string {
	return fmt.Sprintf(`{"schema":"krino.collection/v1","snapshot_sha256":"%x","items":[{"asset":"a","pod":%s},{"asset":"b","pod":%s},{"asset":"c","guest":%s},{"asset":"d","inference":%s}]}`, sha256.Sum256([]byte(baseInventory)), podRecord, strings.ReplaceAll(podRecord, "east", "west"), guestRecord, strings.ReplaceAll(aiRecord, "HASH", strings.Repeat("a", 64)))
}
func collectTest(raw string) ([]byte, error) {
	return CollectEvidence(strings.NewReader(baseInventory), strings.NewReader(raw))
}

func TestCollection(t *testing.T) {
	input := collectionInput()
	data, err := collectTest(input)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("private-")) || !bytes.Contains(data, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte(input))))) {
		t.Fatal("raw fields leaked or digest absent")
	}
	p := readSample(t, data, "")
	if p.Totals.Gaps != 4 || len(p.Findings) != 0 {
		t.Fatal("changed detection or coverage")
	}
	states := map[string]string{}
	for _, c := range p.Checks {
		states[c.Asset+" "+c.Topic] = c.Status
	}
	for k, v := range map[string]string{"a Host access": "review", "a Falco runtime evidence": "review", "b Falco runtime evidence": "review", "c Baseline packages": "review", "d Inference transport": "review", "d Inference dependencies": "reported", "d GPU 2": "missing", "d Model artifact · m": "review"} {
		if states[k] != v {
			t.Error(k, states[k])
		}
	}
	for _, bad := range [][2]string{
		{"east", "west"}, {"k8s.pod.uid", "k8s.pod.name"}, {"2026-12-12T10", "2026-12-14T10"}, {"2026-12-12T10", "2026-12-10T10"},
		{`"id":"vm-1"`, `"id":"vm-2"`}, {`"vm":"vm-1"`, `"vm":"vm-1","vm":"vm-1"`},
		{"KB2", " KB2"}, {`"asset":"d"`, `"asset":"a"`}, {"1.6", "0.1"}, {strings.Repeat("a", 64), strings.Repeat("b", 64)},
		{`"tls":false`, `"tls":false,"loader":"external"`}, {`"snapshot_sha256":"`, `"snapshot_sha256":"a`},
	} {
		mutated := strings.Replace(input, bad[0], bad[1], 1)
		if out, err := collectTest(mutated); err == nil || out != nil {
			t.Error("accepted", bad[0])
		}
	}
	if _, err := collectTest(strings.ReplaceAll(input, "west", "east")); err == nil {
		t.Fatal("duplicate pod")
	}
}
func TestVendorBindings(t *testing.T) {
	for _, v := range []struct{ platform, object string }{
		{"nutanix", `{"metadata":{"kind":"vm","uuid":"vm-1"}}`},
		{"openshift_virtualization", `{"apiVersion":"kubevirt.io/v1","kind":"VirtualMachine","metadata":{"uid":"vm-1","namespace":"app"}}`},
	} {
		raw := strings.NewReplacer("vmware", v.platform, `{"vm":"vm-1","name":"private-guest"}`, v.object, "windows", "linux", "2022", "RHEL").Replace(collectionInput())
		if _, err := collectTest(raw); err != nil {
			t.Fatal(err)
		}
		if _, err := collectTest(strings.Replace(raw, "vm-1", "vm-2", 1)); err == nil {
			t.Fatal("mismatched guest", v.platform)
		}
	}
}
func BenchmarkCollection(b *testing.B) {
	input := collectionInput()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := collectTest(input); err != nil {
			b.Fatal(err)
		}
	}
}
func FuzzCollection(f *testing.F) {
	f.Add("{}")
	f.Add("{")
	f.Add(collectionInput())
	f.Fuzz(func(t *testing.T, input string) {
		data, err := collectTest(input)
		if err == nil {
			p, err := ReadPortfolio(bytes.NewReader(data), false, "")
			if err != nil || p.Totals.Gaps != 4 || len(p.Findings) != 0 {
				t.Fatal("changed coverage")
			}
		} else if data != nil {
			t.Fatal("partial output")
		}
	})
}
