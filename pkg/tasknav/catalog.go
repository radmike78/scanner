// Package tasknav provides offline, task-oriented navigation without an AI dependency.
package tasknav

import (
	"strings"
	"unicode"
)

// Task describes a navigation destination, not a claim of scanner availability.
type Task struct {
	ID       string
	Label    string
	Keywords string
}

// All returns a fresh catalog of intended destinations.
func All() []Task {
	return []Task{
		{"scan", "Scan a workload", "image container registry kubernetes cluster vm virtual machine host server ai model gpu vulnerability"},
		{"risks", "Review risks", "cve findings exposure prioritize vulnerabilities"},
		{"verify", "Verify a fix", "remediation patch rebuild test rollback"},
		{"compliance", "Check compliance", "stig cis scap audit hardening"},
		{"inventory", "View inventory", "assets sbom packages dependencies"},
		{"reports", "Export reports", "sarif json evidence report"},
	}
}

// Search returns destinations matching all query words. Empty input returns common tasks.
func Search(query string) []Task {
	if strings.TrimSpace(query) == "" {
		return All()[:4]
	}
	var words []string
	for _, w := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }) {
		switch w {
		case "i", "want", "to", "the", "a", "an", "my", "can", "you", "please", "how", "do", "for", "on", "me", "show", "is", "are", "with", "this", "our":
			continue
		case "containers":
			w = "container"
		case "fixes":
			w = "fix"
		case "images":
			w = "image"
		case "vms":
			w = "vm"
		}
		words = append(words, w)
	}
	tasks := All()
	if len(words) == 0 {
		return nil
	}
	out := make([]Task, 0)
	for _, task := range tasks {
		haystack := strings.ToLower(task.Label + " " + task.Keywords)
		match := true
		for _, word := range words {
			if !strings.Contains(haystack, word) {
				match = false
				break
			}
		}
		if match {
			out = append(out, task)
		}
	}
	return out
}
