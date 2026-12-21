package main

import (
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

// Project one bounded page from the same tenant-scoped database as the
// authorized fleet report. Do not reveal alerts on other baselines, or copy
// freeform actions, owners and references into the historical projection.
type noticePage struct {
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
