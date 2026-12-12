package verify

import (
	"fmt"
	"io"
	"strings"
)

// WriteText renders a fix test for a terminal. It leads with the verdict in
// words, because "pass_with_warnings" on its own tells a developer nothing
// about whether they can merge.
func WriteText(w io.Writer, r *Result) error {
	fmt.Fprintf(w, "%s — %s\n", strings.ToUpper(strings.ReplaceAll(string(r.Verdict), "_", " ")), r.Headline)
	fmt.Fprintf(w, "finding %s · image %s · %s\n\n", r.FindingID, r.Image, r.Duration.Round(100_000_000))

	for _, s := range r.Steps {
		mark := "ok  "
		switch {
		case s.Skipped:
			mark = "skip"
		case !s.OK:
			mark = "FAIL"
		}
		line := fmt.Sprintf("  [%s] %s", mark, s.Name)
		if s.Detail != "" {
			line += " — " + s.Detail
		}
		fmt.Fprintln(w, line)
	}

	if len(r.Symptoms) > 0 {
		fmt.Fprintln(w, "\nWhat the output says:")
		for _, s := range r.Symptoms {
			attribution := "may be unrelated to the change"
			if s.Attributed {
				attribution = "caused by the change"
			}
			fmt.Fprintf(w, "  · %s (%s)\n", s.Meaning, attribution)
			if s.Suggestion != "" {
				fmt.Fprintf(w, "    %s\n", s.Suggestion)
			}
		}
	}

	if r.Baseline.Comparable || r.Baseline.Summary() != "" {
		fmt.Fprintf(w, "\nBehaviour: %s\n", r.Baseline.Summary())
	}

	// Never replay untrusted process output, which may contain credentials
	// or terminal control sequences, to a developer's terminal or CI log.
	if r.Verdict == VerdictPass || r.Verdict == VerdictPassWithWarnings {
		fmt.Fprintln(w, "\nReview the candidate and its test evidence before proposing any change.")
	} else {
		fmt.Fprintln(w, "\nVerification did not pass. Do not apply this candidate.")
	}
	return nil
}
