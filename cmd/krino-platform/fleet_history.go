package main

import (
	"context"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

// Project one bounded page from the same tenant-scoped database as the
// authorized fleet report. Do not reveal alerts on other baselines, or copy
// freeform actions, owners and references into the historical projection.
type noticePage struct {
	Pages   int          `json:"pages"`
	More    bool         `json:"more_available"`
	After   int64        `json:"after"`
	Through int64        `json:"through"`
	Links   []noticeLink `json:"links"`
}

type noticeLink struct {
	Inventory int       `json:"inventory_index"`
	Task      int       `json:"task_index"`
	Batch     int64     `json:"sequence"`
	Recorded  time.Time `json:"recorded"`
	Review    string    `json:"review"`
	Change    string    `json:"change"`
}

func linkedHistory(result platform.FleetSummary, after int64, batches []platform.FleetBatch) (*noticePage, error) {
	page := &noticePage{After: after, Through: after, Links: []noticeLink{}}
	type key struct {
		Root, Workload string
		Identity       report.Identity
	}
	type position struct{ inventory, task int }
	// Index the bounded notice page rather than the entire fleet.
	relevant := map[key]position{}
	for _, batch := range batches {
		if batch.Sequence <= page.Through || batch.Recorded.IsZero() || batch.Job == "" || batch.Root == "" {
			return nil, failure("invalid fleet notice page")
		}
		page.Through = batch.Sequence
		for _, alert := range batch.Alerts {
			relevant[key{batch.Root, alert.Workload, alert.Identity}] = position{-1, -1}
		}
	}
	for i, entry := range result.Entries {
		for j, task := range entry.Tasks {
			if entry.App != task.App {
				continue
			}
			k := key{entry.Root, entry.Workload, task.Identity}
			if previous, ok := relevant[k]; ok {
				if previous.inventory != -1 {
					return nil, failure("ambiguous fleet notice link")
				}
				relevant[k] = position{i, j}
			}
		}
	}
	for _, batch := range batches {
		for _, alert := range batch.Alerts {
			pos := relevant[key{batch.Root, alert.Workload, alert.Identity}]
			if pos.inventory != -1 {
				page.Links = append(page.Links, noticeLink{pos.inventory, pos.task, batch.Sequence, batch.Recorded.UTC(), batch.Job, alert.Kind})
			}
		}
	}
	return page, nil
}

// Build the export from counters only. No map keys or values come from
// identifiers, analyst input, advisories, timestamps or pagination cursors.
type fleetCounts struct {
	Tasks      int  `json:"tasks"`
	Active     int  `json:"active"`
	Overdue    int  `json:"overdue"`
	Urgent     int  `json:"urgent"`
	Held       int  `json:"held"`
	Historical int  `json:"historical_only"`
	Closed     int  `json:"closed_by_review"`
	Linked     *int `json:"linked_notices_this_page,omitempty"`
}

func validCountFocus(focus string) bool {
	switch focus {
	case "all", "active", "overdue", "urgent", "held", "historical":
		return true
	}
	return false
}

func filteredCounts(result platform.FleetSummary, page *noticePage, focus string) fleetCounts {
	var out fleetCounts
	// Bound auxiliary storage by notice page size even for a large fleet.
	linked := map[[2]int]int{}
	if page != nil {
		out.Linked = new(int)
		for _, l := range page.Links {
			linked[[2]int{l.Inventory, l.Task}]++
		}
	}
	for i, entry := range result.Entries {
		for j, t := range entry.Tasks {
			active := t.State != "human closure"
			overdue := active && t.Overdue
			urgent := active && t.Priority == "Urgent"
			held := active && t.Held
			historical := entry.Status != "partial" || t.Missing
			if !(focus == "all" || focus == "active" && active || focus == "overdue" && overdue ||
				focus == "urgent" && urgent || focus == "held" && held || focus == "historical" && historical) {
				continue
			}
			out.Tasks++
			if active {
				out.Active++
			} else {
				out.Closed++
			}
			if overdue {
				out.Overdue++
			}
			if urgent {
				out.Urgent++
			}
			if held {
				out.Held++
			}
			if historical {
				out.Historical++
			}
			if out.Linked != nil {
				*out.Linked += linked[[2]int{i, j}]
			}
		}
	}
	return out
}

// Use the tenant reader for every page. Sequence gaps are expected with
// shared database sequences. Never infer exhaustion from a short byte-limited page.
func collectHistory(ctx context.Context, read func(context.Context, int64) ([]platform.FleetBatch, error), cursor int64, pages int) ([]platform.FleetBatch, int, bool, error) {
	var batches []platform.FleetBatch
	for i := 0; i <= pages; i++ {
		group, err := read(ctx, cursor)
		if err != nil {
			return nil, 0, false, err
		}
		if len(group) == 0 {
			return batches, i, false, nil
		}
		for _, b := range group {
			if b.Sequence <= cursor {
				return nil, 0, false, failure("non-advancing history")
			}
			cursor = b.Sequence
		}
		if i == pages {
			return batches, i, true, nil
		}
		batches = append(batches, group...)
	}
	return nil, 0, false, failure("invalid history window")
}
