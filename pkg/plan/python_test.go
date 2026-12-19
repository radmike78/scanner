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
