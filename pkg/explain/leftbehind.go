package explain

import (
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/contentscan"
)

// LeftBehind is what one image holds that no version check finds:
// credentials somebody left in it, and signs that something was put there
// to do harm.
type LeftBehind struct {
	Target string `json:"target"`
	// Credentials are listed by where they are and what kind of thing each
	// is. The values are never in a report.
	Credentials []Left `json:"credentials,omitempty"`
	Harm        []Left `json:"signs_of_harm,omitempty"`
	// Sure counts the credentials whose form leaves no doubt.
	Sure int `json:"credentials_confirmed"`
}

// Left is one thing found in one place.
type Left struct {
	What  string `json:"what"`
	Where string `json:"where"`
	Line  int    `json:"line,omitempty"`
	// Name is what the value was called, when it had a name.
	Name string `json:"name,omitempty"`
	// Sure is false for something that only reads like a password.
	Sure bool `json:"confirmed"`
	// Removed is set when a later layer deleted the file. It is still in
	// the image for anyone who pulls it.
	Removed bool   `json:"removed_in_a_later_layer,omitempty"`
	Do      string `json:"what_to_do"`
}

const (
	doReplace = "Replace it where it was issued, so that the one in the image opens nothing. Then rebuild the image without it, and hand the new one to the container when it starts: a mounted secret or your platform's secret store."
	doRemoved = "Replace it where it was issued. Deleting the file in a later step of the build did not take it out of the image: every layer stays readable. Rebuild so that it is never added, with a build secret mount or a build stage whose files are not copied forward."
	doEnv     = "Replace it where it was issued. Do not set it in the image: give it to the container when it starts."
	doHistory = "Replace it where it was issued. A value passed to a build as an argument is recorded in the image for good. Pass it with a build secret mount instead."
	doLikely  = "Have whoever owns this image say whether it is a real password. If it is, replace it and keep it out of the image. If it is an example or a default nobody uses, it can stay."
	doTest    = "This file is harmless: antivirus products use it to check that they work. If nobody put it here to test, find out who did."
	doHarm    = "Have someone look at this before the image runs anywhere. If nobody put it there on purpose, treat the image as compromised: do not run it, and find out where it came from."
)

// leftBehind describes what was found in one image, or returns nil.
func leftBehind(a *asset.Asset, target string) *LeftBehind {
	if a.Facts == nil || len(a.Facts.Secrets)+len(a.Facts.Suspicious) == 0 {
		return nil
	}
	out := &LeftBehind{Target: target}
	for _, h := range a.Facts.Secrets {
		l := Left{What: h.What, Where: h.Path, Line: h.Line, Name: h.Name, Sure: h.Confidence == contentscan.Confirmed, Removed: h.Buried}
		switch {
		case !l.Sure:
			l.Do = doLikely
		case h.Buried:
			l.Do = doRemoved
		case strings.HasSuffix(h.Path, "environment"):
			l.Do = doEnv
		case strings.HasSuffix(h.Path, "build history"):
			l.Do = doHistory
		default:
			l.Do = doReplace
		}
		if l.Sure {
			out.Sure++
		}
		out.Credentials = append(out.Credentials, l)
	}
	// What must be replaced comes before what somebody has to be asked about.
	sort.SliceStable(out.Credentials, func(i, j int) bool { return out.Credentials[i].Sure && !out.Credentials[j].Sure })
	for _, h := range a.Facts.Suspicious {
		l := Left{What: h.What, Where: h.Path, Line: h.Line, Sure: h.Confidence == contentscan.Confirmed, Removed: h.Buried, Do: doHarm}
		if h.Rule == "test-virus" {
			l.Do = doTest
		}
		out.Harm = append(out.Harm, l)
	}
	// The test file last: it is the one sign that is not a danger.
	sort.SliceStable(out.Harm, func(i, j int) bool { return out.Harm[i].Do != doTest && out.Harm[j].Do == doTest })
	return out
}

// Place says where something is, for a person: the file and line, or the
// phrase for somewhere that is not a file.
func (l Left) Place() string {
	s := l.Where
	if l.Line > 0 {
		s += fmt.Sprintf(", line %d", l.Line)
	}
	if l.Name != "" {
		s += " (" + l.Name + ")"
	}
	return s
}

// leftTakeaways are the sentences that go first in a report: neither kind
// is a CVE, and both are more urgent than most.
func leftTakeaways(r *Report) []string {
	var out []string
	if n := r.Counts.SignsOfHarm; n > 0 {
		out = append(out, fmt.Sprintf("%s found that something may have been put in an image to do harm. Have someone look before it runs anywhere. See the Credentials and harm tab.",
			plural(n, "sign was", "signs were")))
	}
	if n := r.Counts.Credentials; n > 0 {
		out = append(out, fmt.Sprintf("%s stored in what was scanned. Anyone who can pull the image can read %s, so treat %s as known: replace %s. See the Credentials and harm tab.",
			plural(n, "credential is", "credentials are"), map[bool]string{true: "it", false: "them"}[n == 1], map[bool]string{true: "it", false: "them"}[n == 1], map[bool]string{true: "it", false: "them"}[n == 1]))
	}
	if n := r.Counts.PossibleCredentials; n > 0 && r.Counts.Credentials == 0 {
		out = append(out, fmt.Sprintf("%s in a settings file. Each needs someone who knows the image to say whether it is real. See the Credentials and harm tab.",
			plural(n, "value reads like a password", "values read like passwords")))
	}
	return out
}
