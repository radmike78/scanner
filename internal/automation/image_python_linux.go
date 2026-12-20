package automation

import (
	"bytes"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/radmike78/scanner/pkg/plan"
)

const pythonAction = "coordinated Python dependency update"

var lockedWheel = regexp.MustCompile(`^([a-z0-9]+(-[a-z0-9]+)*)==([0-9]+[.][0-9]+(?:[.][0-9]+)?) --hash=sha256:([0-9a-f]{64})$`)

// The build receipt authenticates the resolved lock. Independently bind
// every entry, including unchanged transitives, to an approved wheel and
// exactly one installed Syft coordinate on this side of the comparison.
func lockedPackages(raw []byte, pins map[string]string, inventory trialInventory) map[string]string {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil
	}
	found := map[string]string{}
	installed := coordinates(inventory)
	previous := ""
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		parts := lockedWheel.FindStringSubmatch(line)
		if parts == nil || parts[1] <= previous {
			return nil
		}
		name, v := parts[1], parts[3]
		file := strings.ReplaceAll(name, "-", "_") + "-" + v + "-py3-none-any.whl"
		if pins[file] != parts[4] || installed[packageVersion{"python:" + name, v}] != 1 {
			return nil
		}
		found[name] = v
		previous = name
	}
	return found
}

func (d packet) pythonEvidence(j imageJob, r imageReceipt, before, after trialInventory, runtime bool) (string, bool) {
	coordinated := j.Action == pythonAction
	for _, test := range r.Tests {
		if coordinated != (test.Client != nil) || (runtime && coordinated) != (test.Installed != nil) ||
			test.Installed == nil && (test.Bundle != "" || test.Utils != "" || test.Withdrawn != nil) {
			return "", false
		}
	}
	if !coordinated {
		return "", len(j.Targets) == 0 && j.Inputs["python-plan.json"] == "" && r.Original.Lock == "" && r.Candidate.Lock == ""
	}
	var proposal plan.PythonPlan
	if len(j.Targets) != 2 || j.Family != "alpine" || !imageDecode(d.bound("python-plan.json", 8192, j.Inputs["python-plan.json"]), &proposal) || len(proposal.Files) != 2 || len(proposal.Direct) != 2 || len(j.Delta) != 2 {
		return "", false
	}
	inputs := map[string][]byte{}
	for _, name := range []string{"requirements.in", "requirements.txt"} {
		h := j.Inputs[name]
		inputs[h] = d.bound("original."+name, 8192, h)
	}
	replay, output := plan.CoordinatePython(inputs, proposal.Files)
	if replay == nil || !reflect.DeepEqual(replay, &proposal) {
		return "", false
	}
	for name, data := range output {
		if !bytes.Equal(data, d.get("candidate."+name, 8192)) {
			return "", false
		}
	}
	a := lockedPackages(d.bound("original.requirements.lock", 8192, r.Original.Lock), j.Inputs, before)
	b := lockedPackages(d.bound("candidate.requirements.lock", 8192, r.Candidate.Lock), j.Inputs, after)
	if len(a) != 5 || len(b) != 5 {
		return "", false
	}
	if runtime && !runtimeMatches(r.Tests, a, b) {
		return "", false
	}
	for name, pair := range proposal.Direct {
		delta := j.Delta["python:"+name]
		if j.Targets["python:"+name] == "" || len(delta) != 2 || [2]string(delta) != pair || a[name] != pair[0] || b[name] != pair[1] {
			return "", false
		}
		delete(a, name)
		delete(b, name)
	}
	pin := proposal.RepairDigest(r.Tenant, r.Platform, r.Original.Manifest, j.Targets)
	return pin, pin != "" && maps.Equal(a, b)
}

// Match all five observed distributions against the approved lock and
// Syft coordinates. Restart and recovery must be separate observations.
func runtimeMatches(tests map[string]imageProbe, original, candidate map[string]string) bool {
	if len(tests) != 4 || len(original) != 5 || len(candidate) != 5 {
		return false
	}
	for _, name := range []string{"original", "candidate", "restart", "recovery"} {
		expected := original
		bundle, utils := oldBundle, "1e2402e8dabf0dade4b5a32217342487e7429378901c7284b184b990373ef02c"
		roots := []string{"86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b", "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a"}
		if name == "candidate" || name == "restart" {
			expected = candidate
			bundle, utils = newBundle, "5aa53ceab677c2f842fad42359c8ed1ff1c4299c1607789609957a496e4311d4"
			roots = nil
		}
		row := tests[name]
		if row.Bundle != bundle || row.Utils != utils || row.Withdrawn == nil || !slices.Equal(row.Withdrawn, roots) || !maps.Equal(row.Installed, expected) {
			return false
		}
	}
	return true
}
