package plan

import "testing"

func TestPythonPlanReplay(t *testing.T) {
	data := []byte("requests==2.32.3\ncertifi==2024.6.2\n")
	i := SourceInput{"requirements.in", fingerprint(data)}
	e := i.Preview(data, "pypi", "requests", "2.32.3", "2.32.4")
	changes := []ChangeSet{*i.Combine(data, []Edit{*e})}
	inputs := map[string][]byte{i.SHA256: data}
	if p, out := CoordinatePython(inputs, changes); p == nil || string(out[i.Name]) != "requests==2.32.4\ncertifi==2024.6.2\n" {
		t.Fatal(p)
	}
	for _, bad := range [][]ChangeSet{nil, {changes[0], changes[0]}, {{i, changes[0].Edits, i.SHA256}}} {
		if p, _ := CoordinatePython(inputs, bad); p != nil {
			t.Fatal("ambiguous plan")
		}
	}
	if p, _ := CoordinatePython(nil, changes); p != nil {
		t.Fatal("missing input")
	}
}

func TestRepairIdentity(t *testing.T) {
	p := &PythonPlan{Direct: map[string][2]string{"a": {"1", "2"}, "b": {"2", "3"}}}
	manifest := "sha256:" + fingerprint([]byte("baseline"))
	pin := func(tenant, platform, subject string, targets map[string]string) string {
		return p.RepairDigest(tenant, platform, subject, targets)
	}
	targets := map[string]string{"python:a": "first", "python:b": "second"}
	want := pin("blue", "linux/amd64", manifest, targets)
	if want == "" || pin("blue", "linux/amd64", manifest, map[string]string{"python:b": "second", "python:a": "first"}) != want {
		t.Fatal("unstable repair")
	}
	for _, got := range []string{
		pin("other", "linux/amd64", manifest, targets), pin("blue", "linux/arm64", manifest, targets),
		pin("blue", "linux/amd64", "sha256:"+fingerprint([]byte("other")), targets),
		pin("blue", "linux/amd64", manifest, map[string]string{"python:a": "second", "python:b": "first"}),
	} {
		if got == "" || got == want {
			t.Fatal("substituted context")
		}
	}
	delete(targets, "python:a")
	if pin("blue", "linux/amd64", manifest, targets) != "" {
		t.Fatal("missing target")
	}
}
