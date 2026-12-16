package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
)

func TestFleetHTML(t *testing.T) {
	summary := platform.FleetSummary{At: time.Now(), Tenant: "blue", Unavailable: 1}
	entry := platform.FleetEntry{Status: "expired", FleetTarget: platform.FleetTarget{Workload: "node <script>alert()</script>"}}
	entry.Tasks = []platform.FleetTask{{Priority: "Urgent", State: "open", Action: "first"}, {Priority: "High", State: "open", Action: "overdue action", Overdue: true}}
	summary.Entries = []platform.FleetEntry{entry}
	var b bytes.Buffer
	if err := renderFleet(&b, summary); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, "Historical only") || !strings.Contains(html, "Incomplete coverage") || strings.Index(html, "overdue action") >= strings.Index(html, " · first") {
		t.Fatal("unsafe or confusing action order")
	}
}
