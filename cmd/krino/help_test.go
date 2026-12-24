package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// The first thing a person sees is short, and names only commands that
// exist.
func TestTheShortHelpIsShortAndTrue(t *testing.T) {
	var short, full bytes.Buffer
	writeShortUsage(&short)
	writeUsage(&full)
	if n := strings.Count(short.String(), "\n"); n > 40 {
		t.Errorf("the short help is %d lines", n)
	}
	for _, m := range regexp.MustCompile(`(?m)^  krino ([a-z-]+)`).FindAllStringSubmatch(short.String(), -1) {
		name := m[1]
		if name == "help" || name == "COMMAND" {
			continue
		}
		if !strings.Contains(full.String(), "krino "+name) {
			t.Errorf("the short help names %q, which the full list does not have", name)
		}
		// A command that exists does not answer "unknown subcommand".
		if err := run([]string{name, "--help"}); err != nil && strings.Contains(err.Error(), "unknown subcommand") {
			t.Errorf("krino %s: %v", name, err)
		}
	}
	if !strings.Contains(short.String(), "krino help all") {
		t.Error("the short help does not say where the full list is")
	}
}
