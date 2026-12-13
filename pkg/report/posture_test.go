package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestWorkloadChecks(t *testing.T) {
	raw := sample(t, "workloads")
	p := readSample(t, raw, "")
	if p.Totals.Gaps != 5 || p.Totals.Instances != 3 || p.Overlap.One != 3 || len(p.Checks) != 26 || p.Findings[0].Risk.Level != "High" || p.Findings[2].Risk.Level != "High" {
		t.Fatal(p.Totals, len(p.Checks), p.Findings)
	}
	states := map[string]string{}
	for _, c := range p.Checks {
		states[c.Asset+" "+c.Topic] = c.Status
	}
	for k, v := range map[string]string{
		"east/billing/api Network policies": "review", "west/billing/api Network policies": "missing", "guest-windows Vendor patch status": "missing", "guest-windows DISA STIG · DEMO-V": "manual_pass", "inference Model artifact · forecast": "review", "inference CMMC · DEMO-CMMC": "expired", "inference NIST SP 800-171 · DEMO-171": "exception", "east/billing/api CIS · DEMO-CIS-1": "automated_fail",
	} {
		if states[k] != v {
			t.Error(k, states[k], v)
		}
	}
	scoped := readSample(t, raw, "Archive")
	for _, fmt := range []string{"csv", "json", "html"} {
		out := export(t, scoped, fmt)
		if strings.Contains(out, "inference") || strings.Contains(out, "billing/api") || !strings.Contains(out, "manual_pass") {
			t.Fatal(fmt)
		}
	}
	for _, v := range [][2]string{
		{`"signature":"unsigned"`, `"signature":"trusted"`},
		{`"format":"pickle"`, `"format":"pickle","load":"ignored"`},
		{`"method":"manual"`, `"method":"missing"`},
		{`"until":"2026-12-12"`, `"until":"2026-02-29"`},
		{`"egress":0`, `"egress":-1`},
		{`"packages":3`, `"packages":-1`},
		{`"kind":"ai_workload"`, `"kind":"vm_disk"`},
		{strings.Repeat("c", 64), strings.Repeat("0", 64)},
	} {
		bad := bytes.Replace(raw, []byte(v[0]), []byte(v[1]), 1)
		if _, err := ReadPortfolio(bytes.NewReader(bad), false, "Archive"); err == nil {
			t.Error("invalid input outside filter accepted", v[0])
		}
	}
}

func TestNativeWorkloadProjection(t *testing.T) {
	p, err := ReadPortfolio(bytes.NewReader(sample(t, "example-bundle")), true, "")
	if err != nil {
		t.Fatal(err)
	}
	out := export(t, p, "json")
	if !strings.Contains(out, "prod-east / payments") || strings.Contains(out, "service_account") || strings.Contains(out, "host_path") {
		t.Fatal("unexpected native projection")
	}
}

func BenchmarkWorkloadEvidence(b *testing.B) {
	raw := sample(b, "workloads")
	b.ReportAllocs()
	for b.Loop() {
		readSample(b, raw, "")
	}
}
