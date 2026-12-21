package main

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json/v2"
	"flag"
	"html/template"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/radmike78/scanner/internal/automation"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/provenance/blobproof"
)

//go:embed fleet.html
var fleetPage string

type action struct {
	platform.FleetTask
	Notices    []noticeLink
	Shared     int
	Workload   string
	Historical bool
	Request    string
	Receipt    *automation.Receipt
	Validation *trialReview
}

func renderFleet(w io.Writer, result platform.FleetSummary) error {
	return renderTrials(w, result, nil)
}

// A signed historical observation cannot upgrade the partial software
// inventory to host coverage or authorize the dashboard to run anything.
func renderTrials(w io.Writer, result platform.FleetSummary, r *automation.Receipt) error {
	return renderQualification(w, result, r, nil)
}

type trialReview struct {
	State, Classification string
	Application, Recovery bool
	Holds                 []string
}

func renderQualification(w io.Writer, result platform.FleetSummary, r *automation.Receipt, review *trialReview) error {
	return renderHistory(w, result, r, review, nil)
}

func renderHistory(w io.Writer, result platform.FleetSummary, r *automation.Receipt, review *trialReview, pageHistory *noticePage) error {
	links := map[[2]int][]noticeLink{}
	if pageHistory != nil {
		for _, l := range pageHistory.Links {
			key := [2]int{l.Inventory, l.Task}
			links[key] = append(links[key], l)
		}
	}
	if r != nil && !r.ValidTrial(result.At) {
		return failure("inconsistent lab evidence")
	}
	matched := 0
	var list []action
	type workload struct{ app, name string }
	groups := map[string]map[workload]bool{}
	for i, item := range result.Entries {
		for j, task := range item.Tasks {
			a := action{Notices: links[[2]int{i, j}], FleetTask: task, Workload: item.Workload, Historical: item.Status != "partial" || task.Missing}
			link := automation.FleetLink{Artifact: task.Asset, Job: task.Job, Campaign: task.Campaign, App: task.App}
			if !a.Historical && task.State == "open" && task.Job == item.Job && link.Valid() && task.Action != "" {
				b, err := json.Marshal(link)
				if err != nil {
					return err
				}
				a.Request = string(b)
			}
			if r != nil {
				t := r.Trial
				if t.Tenant == result.Tenant && *t.Link == link && t.Advisory == task.Advisory && t.Component == task.Component && t.Installed == task.Installed && task.Action == t.Component+"="+t.Candidate {
					matched++
					if review != nil && (a.Historical || task.Job != item.Job || task.State != "open") {
						return failure("qualification requires a current open task")
					}
					a.Receipt = r
					a.Validation = review
				}
			}
			if !a.Historical && task.Job == item.Job && task.State == "open" && link.Valid() && (task.Kind == "container" || task.Kind == "oci_image" || task.Kind == "container_image") {
				if groups[task.Asset] == nil {
					groups[task.Asset] = map[workload]bool{}
				}
				groups[task.Asset][workload{task.App, item.Workload}] = true
				a.Shared = 1
			}
			list = append(list, a)
		}
	}
	for i, a := range list {
		if a.Shared == 1 {
			list[i].Shared = len(groups[a.Asset])
		}
	}
	if r != nil && matched != 1 {
		return failure("lab evidence does not match one fleet action")
	}
	ranks := []string{"Urgent", "High", "Review", "Routine", "Reviewed"}
	slices.SortStableFunc(list, func(a, b action) int {
		if (a.State == "human closure") != (b.State == "human closure") {
			if a.State == "human closure" {
				return 1
			}
			return -1
		}
		if a.Overdue != b.Overdue {
			if a.Overdue {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(slices.Index(ranks, a.Priority), slices.Index(ranks, b.Priority)), a.Due.Compare(b.Due))
	})
	page, err := template.New("fleet").Parse(fleetPage)
	if err != nil {
		return err
	}
	return page.Execute(w, struct {
		platform.FleetSummary
		Actions []action
		History *noticePage
	}{result, list, pageHistory})
}

func fleet(ctx context.Context, args []string, out io.Writer) error {
	op := args[0]
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "", "private database login")
	var planPath, inbox, pubPath, pin, researchDir string
	var after int64
	var historyCursor, counts, historyPages string
	var relayPath string
	var interval int
	var dashboard bool
	var trialDir, trialPin, profile string
	if op == "software-notices" {
		fs.StringVar(&relayPath, "relay-policy", "", "private approved local relay configuration")
		fs.Int64Var(&after, "after", 0, "last processed notification batch sequence")
	} else {
		fs.StringVar(&researchDir, "research-dir", "", "read-only signed public research directory")
		fs.StringVar(&planPath, "plan", "", "private fleet policy JSON")
		fs.StringVar(&pubPath, "key", "", "trusted reviewer public key")
		fs.StringVar(&pin, "key-sha256", "", "independent reviewer SPKI SHA-256")
		if op == "software-fleet" {
			fs.StringVar(&inbox, "inbox", "", "private review directory")
			fs.IntVar(&interval, "interval", 0, "seconds between cycles (30 to 86400), default once")
		} else {
			fs.StringVar(&profile, "qualification-profile", "", "independent test authority profile for the trial directory")
			fs.StringVar(&trialDir, "trial-dir", "", "private directory of signed guest receipt")
			fs.StringVar(&trialPin, "trial-key-sha256", "", "independently pinned lab evidence key")
			fs.Func("counts", "emit only numeric task counts for all, active, overdue, urgent, held or historical tasks", func(value string) error {
				// Empty or duplicate options must never fall back to detailed output.
				if counts != "" || !validCountFocus(value) {
					return failure("invalid counts focus")
				}
				counts = value
				return nil
			})
			fs.StringVar(&historyPages, "notice-pages", "", "read 1 to 4 successive notice pages (requires --notice-after)")
			fs.StringVar(&historyCursor, "notice-after", "", "include linked fleet notices after this sequence")
			fs.BoolVar(&dashboard, "dashboard", false, "export a standalone HTML report")
		}
	}
	if err := fs.Parse(args[1:]); err == flag.ErrHelp {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return err
	} else if err != nil || fs.NArg() != 0 || after < 0 || op == "software-fleet" && inbox == "" || interval != 0 && (interval < 30 || interval > 86400) {
		return failure("invalid fleet options")
	}
	if counts != "" && dashboard {
		return failure("use --counts with a supported task focus and JSON output")
	}
	pages := 1
	if historyPages != "" {
		if historyCursor == "" || len(historyPages) != 1 || historyPages[0] < '1' || historyPages[0] > '4' {
			return failure("use --notice-pages 1 to 4 with --notice-after")
		}
		pages = int(historyPages[0] - '0')
	}
	var cursor int64
	if historyCursor != "" {
		n, err := strconv.ParseInt(historyCursor, 10, 64)
		if err != nil || n < 0 || strconv.FormatInt(n, 10) != historyCursor {
			return failure("invalid notice cursor")
		}
		cursor = n
	}
	var reviewed *automation.Receipt
	var validation *trialReview
	if profile != "" {
		if !dashboard || trialDir == "" || trialPin != "" {
			return failure("use --dashboard and --trial-dir with the qualification profile")
		}
		var err error
		reviewed, validation, err = qualifiedTrial(trialDir, profile, pin)
		if err != nil {
			return err
		}
	} else if trialDir != "" || trialPin != "" {
		if trialDir == "" || !dashboard || len(trialPin) != 64 || trialPin == pin {
			return failure("use a distinct lab key for a signed dashboard review")
		}
		var err error
		reviewed, err = readTrial(trialDir, trialPin)
		if err != nil {
			return err
		}
	}
	db, err := platform.Open(ctx, *config)
	if err != nil {
		return failure("private fleet database login required")
	}
	defer db.Close()
	write := func(v any) error {
		if err := json.MarshalWrite(out, v); err != nil {
			return err
		}
		_, err := io.WriteString(out, "\n")
		return err
	}
	if op == "software-notices" {
		batches, err := db.FleetNotices(ctx, after)
		if err != nil {
			return err
		}
		if relayPath != "" {
			tenant, role, err := db.Ready(ctx)
			if err != nil {
				return badRelay
			}
			raw, err := platform.Private(relayPath, 16<<10)
			var relay relayPolicy
			if err != nil || json.Unmarshal(raw, &relay, json.RejectUnknownMembers(true)) != nil {
				return badRelay
			}
			window, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			result, err := relay.forward(window, tenant, role, after, batches)
			if err != nil {
				return err
			}
			return write(result)
		}
		return write(batches)
	}
	raw, err := platform.Private(planPath, 1<<20)
	var plan platform.FleetPlan
	if err != nil || json.Unmarshal(raw, &plan, json.RejectUnknownMembers(true)) != nil {
		return failure("invalid fleet plan")
	}
	pub, err := platform.Private(pubPath, 4096)
	if err != nil || len(pin) != 64 {
		return failure("independent reviewer key required")
	}
	key := platform.SoftwareAuthority{Public: pub, Pin: pin}
	var notices []platform.FleetBatch
	var scanned int
	var more bool
	if historyCursor != "" {
		notices, scanned, more, err = collectHistory(ctx, db.FleetNotices, cursor, pages)
		if err != nil {
			return failure("read fleet notices")
		}
	}
	for {
		var result platform.FleetSummary
		if researchDir == "" {
			result, err = db.SoftwareFleet(ctx, plan, key, inbox)
		} else {
			result, err = db.ResearchFleet(ctx, plan, key, inbox, researchDir)
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if interval == 0 {
				return failure("check approved research revision, fleet policy, capacity, permissions and database")
			}
			slog.Warn("fleet cycle failed, check research revision, policy, capacity, permissions and database")
		} else {
			if historyCursor != "" {
				page, err := linkedHistory(result, cursor, notices)
				if err != nil {
					return err
				}
				page.Pages, page.More = scanned, more
				if counts != "" {
					return write(filteredCounts(result, page, counts))
				}
				if dashboard {
					return renderHistory(out, result, reviewed, validation, page)
				}
				return write(struct {
					platform.FleetSummary
					History *noticePage `json:"notice_page"`
				}{result, page})
			}
			if counts != "" {
				return write(filteredCounts(result, nil, counts))
			}
			if dashboard {
				return renderQualification(out, result, reviewed, validation)
			}
			if inbox != "" {
				// Bound recurring output. Detailed tasks belong to the private report.
				for i := range result.Entries {
					result.Entries[i].Tasks = nil
				}
			}
			if err := write(result); err != nil {
				return err
			}
			if inbox != "" && result.Unavailable > 0 {
				if interval == 0 {
					return failure("incomplete fleet intake, inspect private results and retry")
				}
				slog.Warn("some fleet inputs unavailable or rejected", "count", result.Unavailable)
			}
		}
		if interval == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Duration(interval) * time.Second):
		}
	}
}

func readTrial(dir, pin string) (*automation.Receipt, error) {
	body, err := platform.Private(filepath.Join(dir, "receipt.json"), 16384)
	pub, e1 := platform.Private(filepath.Join(dir, "reviewer.pem"), 4096)
	sig, e2 := platform.Private(filepath.Join(dir, "receipt.bundle"), 4096)
	var r automation.Receipt
	if err != nil || e1 != nil || e2 != nil {
		return nil, failure("missing private trial evidence")
	}
	if _, err = blobproof.VerifyPrivate(body, pub, sig, nil, nil, pin); err != nil || json.Unmarshal(body, &r, json.RejectUnknownMembers(true)) != nil {
		return nil, failure("invalid trial evidence or signature")
	}
	return &r, nil
}
