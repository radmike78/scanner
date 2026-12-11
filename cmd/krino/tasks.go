package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/radmike78/scanner/pkg/tasknav"
)

// Navigation is offline and never executes user input.
func tasks(w io.Writer, args []string) error {
	if len(args) == 1 && args[0] == "--all" {
		fmt.Fprintln(w, "All tools")
		for _, t := range tasknav.All() {
			printTask(w, t)
		}
		writeUsage(w)
		return nil
	}
	matches := tasknav.Search(strings.Join(args, " "))
	if len(matches) == 0 {
		return fmt.Errorf("no matching tasks. Try krino tasks --all")
	}
	fmt.Fprintln(w, "What are you looking to do?")
	for _, t := range matches {
		printTask(w, t)
	}
	fmt.Fprintln(w, "All tools    krino tasks --all")
	return nil
}

func printTask(w io.Writer, t tasknav.Task) {
	guide := map[string]string{
		"scan":       "Check workload support and registry access first. See krino help for supported inputs.",
		"risks":      "Choose a saved assessment, then run krino triage --bundle FILE.",
		"verify":     "Select a finding, then preview with krino verify --bundle FILE --finding ID --dry-run. Execution requires Podman.",
		"compliance": "Unavailable here. No compliance assessment has run.",
		"inventory":  "Open a saved bundle to review its recorded assets and packages.",
		"reports":    "Run krino report --snapshot FILE --format html or use --bundle FILE for saved Krino results.",
	}
	fmt.Fprintf(w, "\n%s\n  %s\n\n", t.Label, guide[t.ID])
}
