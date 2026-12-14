package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/radmike78/scanner/pkg/autofix"
)

func TestProposalPublication(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "BRANCH.txt")
	target := filepath.Join(t.TempDir(), "original")
	if err := os.WriteFile(target, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	p := &autofix.Proposal{Contents: "fixture"}
	if err := writeProposal(dir, p); err == nil {
		t.Fatal("overwrote symlink")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "existing" {
		t.Fatal("overwrote target")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("partial publication")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := writeProposal(dir, p); err != nil {
		t.Fatal(err)
	}
	if err := writeProposal(dir, p); err == nil {
		t.Fatal("overwrote proposal")
	}
	for _, name := range []string{"Containerfile", "COMMIT_MSG.txt", "BRANCH.txt", "PULL_REQUEST.md"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("missing or exposed file")
		}
	}
}
