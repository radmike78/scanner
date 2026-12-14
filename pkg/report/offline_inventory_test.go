package report

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestExtractedPackageInventory(t *testing.T) {
	const stanza = "Package: demo\nArchitecture: amd64\nStatus: hold ok installed\nVersion: 1:2-3\nDescription: example\n Status: half-installed\n\n"
	const rpm = "kernel:x86_64\t0:6.10-24.el9\n"
	for _, test := range []struct {
		format, raw string
		good        bool
	}{
		{"dpkg-status", stanza, true}, {"dpkg-status", stanza + stanza, false},
		{"dpkg-status", strings.TrimSpace(stanza), false},
		{"dpkg-status", strings.Replace(stanza, "Version:", "version: 2\nVersion:", 1), false},
		{"dpkg-status", strings.Replace(stanza, "hold ok installed", "install ok unpacked", 1), false},
		{"dpkg-status", strings.Replace(stanza, "Architecture:", " bad\nArchitecture:", 1), false},
		{"rpm-query", rpm, true}, {"rpm-query", rpm + rpm, false},
		{"rpm-query", rpm + strings.Replace(rpm, "24.", "25.", 1), true},
		{"rpm-query", strings.Replace(rpm, "0:", "", 1), false},
	} {
		g := guestExport{OS: "linux", Export: &PackageExport{test.format, fmt.Sprintf("%x", sha256.Sum256([]byte(test.raw)))}}
		if g.readPackages(strings.NewReader(test.raw)) != test.good {
			t.Errorf("unexpected %s result", test.format)
		}
	}
}

func TestManagementInventoryPage(t *testing.T) {
	for _, row := range []struct{ platform, page string }{
		{"vmware", `[{"vm":"other"},{"vm":"vm-1"}]`},
		{"nutanix", `{"entities":[{"metadata":{"uuid":"vm-1","kind":"vm"}}]}`},
		{"openshift_virtualization", `{"apiVersion":"kubevirt.io/v1","kind":"VirtualMachineList","items":[{"apiVersion":"kubevirt.io/v1","kind":"VirtualMachine","metadata":{"namespace":"blue","uid":"vm-1"}}]}`},
	} {
		guest := strings.Replace(guestRecord, "vmware", row.platform, 1)
		guest = strings.Replace(guest, `"object":{"vm":"vm-1","name":"private-guest"}`, `"management_page":`+row.page, 1)
		doc := fmt.Sprintf(`{"schema":"krino.collection/v1","snapshot_sha256":"%x","items":[{"asset":"c","guest":%s}]}`, sha256.Sum256([]byte(baseInventory)), guest)
		out, err := CollectEvidence(strings.NewReader(baseInventory), strings.NewReader(doc))
		if err != nil || bytes.Contains(out, []byte("management_page")) || readSample(t, out, "").Totals.Gaps != 4 {
			t.Fatal(row.platform, err)
		}
		if _, err := CollectEvidence(strings.NewReader(baseInventory), strings.NewReader(strings.Replace(doc, `"id":"vm-1"`, `"id":"missing"`, 1))); err == nil {
			t.Fatal("wrong machine")
		}
	}
	g := guestExport{Platform: "vmware", ID: "vm-1", Page: []byte(`[{"vm":"vm-1"},{"vm":"vm-1"}]`)}
	if g.selectMachine() {
		t.Fatal("duplicate VM")
	}
}

func TestGPUInventory(t *testing.T) {
	const uuid = "GPU-01234567-1234-5678-1234-000000000001"
	const csv = uuid + `, Test Device, 555.42.02\n`
	doc := fmt.Sprintf(`{"schema":"krino.collection/v1","snapshot_sha256":"%x","items":[{"asset":"d","inference":{"gpu_export":{"nvidia_smi_csv":"%s","cuda_version_json":{"cuda":{"version":"12.4.1"}}}}}]}`, sha256.Sum256([]byte(baseInventory)), csv)
	out, err := CollectEvidence(strings.NewReader(baseInventory), strings.NewReader(doc))
	if err != nil || bytes.Contains(out, []byte(uuid)) || !bytes.Contains(out, []byte("12.4.1")) || bytes.Contains(out, []byte(`"cuda":"12.4.1"`)) {
		t.Fatal("device projection", err)
	}
	p := readSample(t, out, "")
	data := fmt.Sprint(p.Checks)
	if !strings.Contains(data, "CUDA toolkit") || !strings.Contains(data, "GPU 1") || p.Totals.Gaps != 4 {
		t.Fatal("missing posture")
	}
	for _, bad := range []string{strings.Replace(doc, csv, csv+csv, 1), strings.Replace(doc, "555.42.02", "N/A", 1), strings.Replace(doc, "12.4.1", "?", 1), strings.Replace(doc, `"gpu_export"`, `"accelerators":[],"gpu_export"`, 1)} {
		if _, err := CollectEvidence(strings.NewReader(baseInventory), strings.NewReader(bad)); err == nil {
			t.Fatal("ambiguous GPU")
		}
	}
}
