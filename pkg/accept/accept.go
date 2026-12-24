// Package accept records decisions to live with a vulnerability for a
// while: who decided, why, who answers for it, and until when.
//
// An accepted risk is not a way to make a finding disappear. It moves the
// finding out of the list of things to do and into a list of its own, with
// the name of whoever accepted it beside it, and it ends on a date. When
// the date passes the finding is counted again without anyone having to
// remember.
package accept

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// Risk is one accepted risk.
type Risk struct {
	ID string `json:"id"`
	// Vulnerability is its number: CVE-2026-1234, GHSA-xxxx-xxxx-xxxx.
	Vulnerability string `json:"vulnerability"`
	// Where is the image it is accepted in, by name without a tag or a
	// digest, so that a rebuild of the same software is still covered.
	// Empty means everywhere.
	Where string `json:"where,omitempty"`
	// Package narrows it to one package. Empty means any.
	Package string `json:"package,omitempty"`
	// Reason is why it is acceptable for now. It is what an auditor reads.
	Reason string `json:"reason"`
	// Owner is the person or team that answers for the risk.
	Owner string `json:"owner"`
	// By is who recorded the decision, and At when.
	By string    `json:"accepted_by"`
	At time.Time `json:"accepted_at"`
	// Until is when it ends. There is no acceptance without an end.
	Until time.Time `json:"until"`
}

// Longest is how far ahead an acceptance may end. A risk that is still
// acceptable after that can be accepted again, by someone, on the record.
const Longest = 366 * 24 * time.Hour

var (
	idForm    = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,19}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z][A-Z0-9]{1,15}-[0-9]{4}-[0-9A-Za-z:._-]{1,40})$`)
	whereForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}$`)
	pkgForm   = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._+:/-]{0,199}$`)
)

// Check says what is wrong with an acceptance as it was typed, or tidies
// it and returns nil.
func (r *Risk) Check(now time.Time) error {
	r.Vulnerability = strings.ToUpper(strings.TrimSpace(r.Vulnerability))
	if strings.HasPrefix(r.Vulnerability, "GHSA-") {
		r.Vulnerability = "GHSA-" + strings.ToLower(r.Vulnerability[5:])
	}
	r.Where, r.Package = Repository(strings.TrimSpace(r.Where)), strings.TrimSpace(r.Package)
	r.Reason, r.Owner = strings.TrimSpace(r.Reason), strings.TrimSpace(r.Owner)
	switch {
	case !idForm.MatchString(r.Vulnerability):
		return errors.New("give the vulnerability's number, such as CVE-2026-1234")
	case r.Where != "" && !whereForm.MatchString(r.Where):
		return errors.New("give the image's name, such as registry.example.com/team/app, or leave it empty for everywhere")
	case r.Package != "" && !pkgForm.MatchString(r.Package):
		return errors.New("that is not the name of a package")
	case len(r.Reason) < 15:
		return errors.New("say why it is acceptable for now, in a sentence. An auditor will read it")
	case len(r.Reason) > 1000 || strings.ContainsAny(r.Reason, "\x00"):
		return errors.New("keep the reason to a few sentences")
	case r.Owner == "" || len(r.Owner) > 120 || strings.ContainsAny(r.Owner, "\n\r\x00"):
		return errors.New("name the person or team that answers for this risk")
	case r.Until.IsZero():
		return errors.New("give the date it ends. Nothing is accepted without an end")
	case !r.Until.After(now):
		return errors.New("the date it ends has to be in the future")
	case r.Until.Sub(now) > Longest:
		return errors.New("it can run for a year at most. After that somebody decides again")
	}
	return nil
}

// Repository takes the tag and the digest off an image's name.
func Repository(name string) string {
	if i := strings.Index(name, "@"); i >= 0 {
		name = name[:i]
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return name
}

// Expired reports whether it has ended.
func (r Risk) Expired(now time.Time) bool { return !r.Until.After(now) }

// matches reports whether it is about this vulnerability in this package
// of this image, whether or not it has ended.
func (r Risk) matches(id, pkg, image string) bool {
	return strings.EqualFold(r.Vulnerability, id) && (r.Package == "" || r.Package == pkg) && (r.Where == "" || r.Where == Repository(image))
}

// Covered is a finding an acceptance applies to.
type Covered struct {
	Finding finding.Finding
	// Image is the name of what it was found in.
	Image string
	Risk  Risk
}

// Split divides findings into those to act on and those covered by an
// acceptance that has not ended. lapsed are the findings an ended
// acceptance used to cover: they are in active, and are returned so that a
// report can say the acceptance has run out.
func Split(findings []finding.Finding, risks []Risk, g *asset.Graph, now time.Time) (active []finding.Finding, covered, lapsed []Covered) {
	if len(risks) == 0 {
		return findings, nil, nil
	}
	names := map[string]string{}
	if g != nil {
		for _, a := range g.Assets {
			name := a.Source.Reference
			if name == "" {
				name = a.Name
			}
			names[a.ID] = name
		}
	}
	for _, f := range findings {
		// Only a vulnerability is something to accept. A credential in an
		// image or a sign of harm is not a risk to live with.
		pkg := ""
		if f.Package != nil {
			pkg = f.Package.Name
		}
		var live, dead *Risk
		if f.Category == finding.CategoryVulnerability {
			for i := range risks {
				r := &risks[i]
				if !r.matches(f.RuleID, pkg, names[f.Asset]) {
					continue
				}
				if r.Expired(now) {
					dead = r
				} else if live == nil || r.Until.After(live.Until) {
					live = r
				}
			}
		}
		switch {
		case live != nil:
			covered = append(covered, Covered{Finding: f, Image: names[f.Asset], Risk: *live})
		case dead != nil:
			lapsed = append(lapsed, Covered{Finding: f, Image: names[f.Asset], Risk: *dead})
			active = append(active, f)
		default:
			active = append(active, f)
		}
	}
	return active, covered, lapsed
}

// Store keeps the accepted risks in one file.
type Store struct {
	Path string
	mu   sync.Mutex
}

// Most bounds the list.
const Most = 2000

// Read reads a file of accepted risks. A file that is not there is an
// empty list.
func Read(path string) ([]Risk, error) {
	data, err := fileguard.Read(path, 8<<20, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Risk
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("the file of accepted risks could not be read")
	}
	for _, r := range out {
		if !idForm.MatchString(r.Vulnerability) || r.Until.IsZero() || r.By == "" {
			return nil, errors.New("the file of accepted risks holds an entry with no vulnerability, no end date or nobody's name on it")
		}
	}
	return out, nil
}

// List returns the accepted risks, those that end soonest first.
func (s *Store) List() ([]Risk, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, err := Read(s.Path)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Until.Before(out[j].Until) })
	return out, err
}

func (s *Store) write(list []Risk) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	return fileguard.Replace(s.Path, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	})
}

// Add records an acceptance that has passed Check, and returns it with
// its ID.
func (s *Store) Add(r Risk) (Risk, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := Read(s.Path)
	if err != nil {
		return r, err
	}
	if len(list) >= Most {
		return r, errors.New("there are already as many accepted risks as Krino keeps. Remove the ones that have ended")
	}
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return r, err
	}
	r.ID = hex.EncodeToString(raw)
	return r, s.write(append(list, r))
}

// Remove ends an acceptance early, and returns it.
func (s *Store) Remove(id string) (Risk, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := Read(s.Path)
	if err != nil {
		return Risk{}, err
	}
	for i, r := range list {
		if r.ID == id {
			return r, s.write(append(list[:i:i], list[i+1:]...))
		}
	}
	return Risk{}, os.ErrNotExist
}

// ValidID says whether a string is in the form of a vulnerability's
// identifier: a CVE, a GitHub advisory, or a vendor's advisory number.
func ValidID(id string) bool { return idForm.MatchString(id) }
