package automation

import (
	"regexp"
	"slices"
	"time"
)

var hostID = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
var artifactID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var hash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var jobID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var guestChecks = []string{"catalog", "baseline", "resolution", "candidate", "restart", "reboot", "postflight", "recovery"}

// A fleet link is a correlation reference only. Full, independently signed
// host evidence and a fresh permit remain compulsory.
type FleetLink struct {
	Artifact string `json:"artifact"`
	Job      string `json:"job"`
	Campaign string `json:"campaign"`
	App      string `json:"application"`
}

func (link *FleetLink) Valid() bool {
	return link != nil && link.App != "" && artifactID.MatchString(link.Artifact) && jobID.MatchString(link.Job) && hash.MatchString(link.Campaign)
}

type TrialInfo struct {
	Link         *FleetLink `json:"fleet,omitempty"`
	Tenant       string     `json:"tenant"`
	Target       string     `json:"target"`
	Profile      string     `json:"profile"`
	Distribution string     `json:"distribution"`
	Component    string     `json:"component"`
	Installed    string     `json:"installed"`
	Candidate    string     `json:"candidate"`
	Advisory     string     `json:"advisory"`
	Reference    string     `json:"reference"`
	Fix          string     `json:"fix_path"`
	Disk         string     `json:"disk_sha256"`
	Catalog      string     `json:"catalog_sha256"`
	Image        string     `json:"image_id"`
}

type Receipt struct {
	Trial    *TrialInfo   `json:"trial,omitempty"`
	Guest    *guestResult `json:"guest,omitempty"`
	Permit   string       `json:"permit_sha256"`
	Started  time.Time    `json:"started_at"`
	Finished time.Time    `json:"finished_at"`
	State    string       `json:"state"`
	Checks   []string     `json:"checks"`
}

type guestInventory struct {
	Inventory     string `json:"inventory"`
	Others        string `json:"others"`
	Configuration string `json:"configuration"`
	Count         int    `json:"count"`
}

type boot struct {
	ApplicationMS int             `json:"application_ms,omitempty"`
	CandidateMS   int             `json:"candidate_ms,omitempty"`
	ID            string          `json:"boot"`
	Stage         string          `json:"stage"`
	Seconds       int             `json:"seconds"`
	Before        *guestInventory `json:"before,omitempty"`
	After         *guestInventory `json:"after,omitempty"`
	Transaction   string          `json:"transaction,omitempty"`
}

type guestResult struct {
	Apply    *boot `json:"apply,omitempty"`
	Post     *boot `json:"postflight,omitempty"`
	Recovery *boot `json:"recovery,omitempty"`
}

var bootID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

// A provider's success flag alone never establishes a completed rehearsal.
func (g *guestResult) consistent() bool {
	if g == nil {
		return false
	}
	seen := map[string]bool{}
	for _, b := range []*boot{g.Apply, g.Post, g.Recovery} {
		if b == nil || b.Stage != "passed" || !bootID.MatchString(b.ID) || seen[b.ID] || b.Seconds <= 0 || b.Seconds > 390 || b.Before == nil || b != g.Apply && (b.After != nil || b.Transaction != "") {
			return false
		}
		seen[b.ID] = true
	}
	a, b := g.Apply.Before, g.Apply.After
	return b != nil && hash.MatchString(g.Apply.Transaction) && *a == *g.Recovery.Before && *b == *g.Post.Before &&
		a.Count > 0 && a.Count == b.Count && hash.MatchString(a.Inventory) && hash.MatchString(b.Inventory) && a.Inventory != b.Inventory &&
		hash.MatchString(a.Others) && a.Others == b.Others && hash.MatchString(a.Configuration) && a.Configuration == b.Configuration
}

// ValidTrial checks a historical receipt after external signature verification.
// Any missing observations remain quarantined. This never grants closure.
func (r Receipt) ValidTrial(now time.Time) bool {
	t := r.Trial
	if t == nil || !t.Link.Valid() || !hostID.MatchString(t.Target) || !hash.MatchString(r.Permit) || !hash.MatchString(t.Image) || !hash.MatchString(t.Disk) || !hash.MatchString(t.Catalog) || r.Started.IsZero() || r.Finished.After(now) || !r.Finished.After(r.Started) {
		return false
	}
	return r.State == "quarantined" || r.State == "guest_rehearsed" && slices.Equal(r.Checks, guestChecks) && r.Guest.consistent() && r.Finished.Sub(r.Started) <= 23*time.Minute
}
