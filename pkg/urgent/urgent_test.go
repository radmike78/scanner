package urgent

import (
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

var now = time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)

func workload(exp asset.Exposure) *asset.Asset {
	return &asset.Asset{
		ID:   "asset-1",
		Kind: asset.KindRunningContainer,
		Workload: &asset.Workload{
			Namespace:      "payments",
			Name:           "api",
			ServiceAccount: "api-sa",
			Exposure:       exp,
		},
	}
}

func vuln(rule string, mod func(*finding.Finding)) finding.Finding {
	f := finding.Finding{
		ID:        rule,
		Category:  finding.CategoryVulnerability,
		RuleID:    rule,
		Asset:     "asset-1",
		Severity:  finding.SeverityHigh,
		Package:   &finding.PackageRef{AssetID: "asset-1", PackageID: rule + "-pkg", Name: "openssl", Version: "3.0.1"},
		FirstSeen: now,
	}
	if mod != nil {
		mod(&f)
	}
	return f
}

func estate(assets ...*asset.Asset) *asset.Graph {
	g := &asset.Graph{}
	for _, a := range assets {
		g.Assets = append(g.Assets, *a)
	}
	return g
}

// A KEV entry is in the lane whether or not anybody has watched the asset.
// Nobody looking is not the same as nothing running.
func TestKEVEntersLaneWhenUnobserved(t *testing.T) {
	f := vuln("CVE-2026-1", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.Reachability = finding.ReachabilityUnobserved
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureCluster)), nil, DefaultPolicy(), now)
	if len(lane.Entries) != 1 {
		t.Fatalf("want the KEV finding in the lane, got %d entries", len(lane.Entries))
	}
	if got := lane.Entries[0].Triggers[0]; got != TriggerKEV {
		t.Fatalf("trigger = %q, want %q", got, TriggerKEV)
	}
}

// Positive evidence that the code is never touched is the one way out.
func TestKEVExemptOnlyWhenProvenUnused(t *testing.T) {
	f := vuln("CVE-2026-2", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.Reachability = finding.ReachabilityInstalled
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if len(lane.Entries) != 0 {
		t.Fatalf("proven-unused KEV should stay out of the fast lane, got %d entries", len(lane.Entries))
	}
}

func TestKEVRunningIsRecordedSeparately(t *testing.T) {
	f := vuln("CVE-2026-3", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.Reachability = finding.ReachabilityExecuted
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureCluster)), nil, DefaultPolicy(), now)
	if len(lane.Entries) != 1 || lane.Entries[0].Triggers[0] != TriggerExploitedAndRunning {
		t.Fatalf("want a known_exploited_and_running trigger, got %+v", lane.Entries)
	}
}

// Non-KEV entry needs both halves: likely to be exploited AND reachable.
func TestEPSSNeedsExposure(t *testing.T) {
	f := vuln("CVE-2026-4", func(f *finding.Finding) { f.Threat.EPSS = 0.91 })

	internal := Select([]finding.Finding{f}, estate(workload(asset.ExposureCluster)), nil, DefaultPolicy(), now)
	if len(internal.Entries) != 0 {
		t.Fatalf("high EPSS on a cluster-internal workload is not fast-lane work, got %d", len(internal.Entries))
	}

	exposed := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if len(exposed.Entries) != 1 || exposed.Entries[0].Triggers[0] != TriggerHighEPSSExposed {
		t.Fatalf("want likely_exploited_and_exposed, got %+v", exposed.Entries)
	}
}

func TestEPSSBelowThresholdStaysOut(t *testing.T) {
	f := vuln("CVE-2026-5", func(f *finding.Finding) { f.Threat.EPSS = 0.2 })
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if len(lane.Entries) != 0 {
		t.Fatalf("EPSS 0.2 should not open a 24-hour clock, got %d entries", len(lane.Entries))
	}
}

// A VEX-backed suppression is not relitigated by the lane.
func TestSuppressedStaysSuppressed(t *testing.T) {
	f := vuln("CVE-2026-6", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.Score = &finding.Score{Action: finding.ActionSuppress, SuppressedBy: "vendor VEX: not_affected"}
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if len(lane.Entries) != 0 {
		t.Fatalf("suppressed findings must not reappear in the fast lane, got %d", len(lane.Entries))
	}
}

func TestWindowDependsOnExposure(t *testing.T) {
	f := vuln("CVE-2026-7", func(f *finding.Finding) { f.Threat.KEV = true })

	internet := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if got := internet.Entries[0].DueAt.Sub(now); got != 24*time.Hour {
		t.Fatalf("internet-facing window = %s, want 24h", got)
	}
	if !strings.Contains(internet.Entries[0].DueReason, "internet-facing") {
		t.Fatalf("due reason should name the clock, got %q", internet.Entries[0].DueReason)
	}

	internal := Select([]finding.Finding{f}, estate(workload(asset.ExposureCluster)), nil, DefaultPolicy(), now)
	if got := internal.Entries[0].DueAt.Sub(now); got != 72*time.Hour {
		t.Fatalf("internal window = %s, want 72h", got)
	}
}

// CISA's deadline is an external obligation, so local policy may not relax it.
func TestEarlierCISADueDateWins(t *testing.T) {
	due := now.Add(6 * time.Hour)
	f := vuln("CVE-2026-8", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.Threat.KEVDueAt = due
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	e := lane.Entries[0]
	if !e.DueAt.Equal(due) {
		t.Fatalf("due = %s, want CISA's %s", e.DueAt, due)
	}
	if !strings.Contains(e.DueReason, "CISA") {
		t.Fatalf("due reason = %q, want it to name CISA", e.DueReason)
	}
}

// A CISA date months out does not get to extend a 24-hour clock.
func TestLaterCISADueDateDoesNotExtend(t *testing.T) {
	f := vuln("CVE-2026-9", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.Threat.KEVDueAt = now.Add(21 * 24 * time.Hour)
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if got := lane.Entries[0].DueAt.Sub(now); got != 24*time.Hour {
		t.Fatalf("window = %s, want the local 24h to hold", got)
	}
}

// The clock starts when we first saw it, not when the report was generated.
func TestClockRunsFromFirstSighting(t *testing.T) {
	f := vuln("CVE-2026-10", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FirstSeen = now.Add(-20 * time.Hour)
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if got := lane.Entries[0].Remaining(now); got != 4*time.Hour {
		t.Fatalf("remaining = %s, want 4h", got)
	}
}

func TestPassedWindowIsBreach(t *testing.T) {
	f := vuln("CVE-2026-11", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FirstSeen = now.Add(-30 * time.Hour)
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if lane.Entries[0].State != StateBreached {
		t.Fatalf("state = %q, want breached", lane.Entries[0].State)
	}
	if len(lane.Breached()) != 1 {
		t.Fatalf("Breached() = %d, want 1", len(lane.Breached()))
	}
}

// Taking it is not the same as doing it: acknowledgement does not stop the clock.
func TestAcknowledgementDoesNotStopTheClock(t *testing.T) {
	f := vuln("CVE-2026-12", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FirstSeen = now.Add(-30 * time.Hour)
	})
	ledger := Ledger{f.Key(): {Key: f.Key(), State: StateAcknowledged, By: "sam", At: now.Add(-25 * time.Hour)}}
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), ledger, DefaultPolicy(), now)
	if lane.Entries[0].State != StateBreached {
		t.Fatalf("an acknowledged-but-unfixed entry past its window is a breach, got %q", lane.Entries[0].State)
	}
}

func TestMitigationClosesTheClock(t *testing.T) {
	f := vuln("CVE-2026-13", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FirstSeen = now.Add(-30 * time.Hour)
	})
	ledger := Ledger{f.Key(): {Key: f.Key(), State: StateMitigated, By: "sam", At: now.Add(-26 * time.Hour), Note: "ingress withdrawn"}}
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), ledger, DefaultPolicy(), now)
	e := lane.Entries[0]
	if e.State != StateMitigated {
		t.Fatalf("state = %q, want mitigated", e.State)
	}
	if e.Overdue(now) {
		t.Fatalf("a mitigated entry is not overdue")
	}
	if len(lane.Breached()) != 0 {
		t.Fatalf("Breached() = %d, want 0", len(lane.Breached()))
	}
}

func TestAcceptanceHoldsUntilItExpires(t *testing.T) {
	f := vuln("CVE-2026-14", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FirstSeen = now.Add(-30 * time.Hour)
	})
	ack := Acknowledgement{Key: f.Key(), State: StateAccepted, By: "dana", At: now.Add(-28 * time.Hour), Note: "compensating WAF rule", Until: now.Add(48 * time.Hour)}
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), Ledger{f.Key(): ack}, DefaultPolicy(), now)
	if lane.Entries[0].State != StateAccepted {
		t.Fatalf("state = %q, want accepted", lane.Entries[0].State)
	}

	// An acceptance that ran out stops protecting anything.
	ack.Until = now.Add(-1 * time.Hour)
	expired := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), Ledger{f.Key(): ack}, DefaultPolicy(), now)
	e := expired.Entries[0]
	if e.State != StateBreached {
		t.Fatalf("expired acceptance state = %q, want breached", e.State)
	}
	if e.Ack == nil || e.Ack.By != "dana" {
		t.Fatalf("a breach must still name who accepted it, got %+v", e.Ack)
	}
}

func TestSortedBySoonestDeadline(t *testing.T) {
	late := vuln("CVE-2026-20", func(f *finding.Finding) { f.Threat.KEV = true })
	soon := vuln("CVE-2026-21", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.Threat.KEVDueAt = now.Add(2 * time.Hour)
	})
	lane := Select([]finding.Finding{late, soon}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if lane.Entries[0].Finding.RuleID != "CVE-2026-21" {
		t.Fatalf("lane order = %s first, want the soonest deadline first", lane.Entries[0].Finding.RuleID)
	}
	next, ok := lane.Soonest()
	if !ok || next.Finding.RuleID != "CVE-2026-21" {
		t.Fatalf("Soonest() = %+v, %v", next, ok)
	}
}

// Overflow is reported, never trimmed: a lane that silently drops entries is
// exactly the backlog it was meant to replace.
func TestOversubscriptionKeepsEveryEntry(t *testing.T) {
	var fs []finding.Finding
	for i := 0; i < 14; i++ {
		fs = append(fs, vuln(string(rune('A'+i))+"-CVE", func(f *finding.Finding) { f.Threat.KEV = true }))
	}
	p := DefaultPolicy()
	lane := Select(fs, estate(workload(asset.ExposureInternet)), nil, p, now)
	if len(lane.Entries) != 14 {
		t.Fatalf("entries = %d, want all 14 kept", len(lane.Entries))
	}
	if !lane.Oversubscribed {
		t.Fatalf("14 entries against a cap of %d should be flagged", p.MaxLaneSize)
	}
	if !strings.Contains(lane.Summary(), "cap of 10") {
		t.Fatalf("summary should say the lane is over its cap: %q", lane.Summary())
	}
}

func TestInterimContainment(t *testing.T) {
	f := vuln("CVE-2026-30", func(f *finding.Finding) { f.Threat.KEV = true })

	exposed := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if !strings.Contains(exposed.Entries[0].Interim, "ingress") {
		t.Fatalf("interim = %q, want the ingress advice", exposed.Entries[0].Interim)
	}

	priv := workload(asset.ExposureCluster)
	priv.Workload.Privileged = true
	privileged := Select([]finding.Finding{f}, estate(priv), nil, DefaultPolicy(), now)
	if !strings.Contains(privileged.Entries[0].Interim, "host privilege") {
		t.Fatalf("interim = %q, want the host-privilege advice", privileged.Entries[0].Interim)
	}
}

func TestOwnerFallsBackToNamespace(t *testing.T) {
	a := workload(asset.ExposureInternet)
	a.Workload.ServiceAccount = "default"
	f := vuln("CVE-2026-31", func(f *finding.Finding) { f.Threat.KEV = true })
	lane := Select([]finding.Finding{f}, estate(a), nil, DefaultPolicy(), now)
	if lane.Entries[0].Owner != "payments" {
		t.Fatalf("owner = %q, want the namespace when the service account says nothing", lane.Entries[0].Owner)
	}
}

func TestEmptyLaneSaysSo(t *testing.T) {
	f := vuln("CVE-2026-40", nil)
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	if len(lane.Entries) != 0 {
		t.Fatalf("an ordinary finding does not belong in the fast lane")
	}
	if !strings.Contains(lane.Summary(), "empty") {
		t.Fatalf("summary = %q", lane.Summary())
	}
	if lane.Oversubscribed {
		t.Fatalf("an empty lane is not oversubscribed")
	}
}

func TestDescribeCarriesTheDecision(t *testing.T) {
	f := vuln("CVE-2026-41", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FixedVersion = "3.0.14"
	})
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	out := lane.Entries[0].Describe(now)
	for _, want := range []string{"CVE-2026-41", "openssl 3.0.1", "3.0.14", "CISA KEV", "ingress"} {
		if !strings.Contains(out, want) {
			t.Fatalf("Describe() missing %q:\n%s", want, out)
		}
	}
}

// An asset nobody has placed yet still gets a clock, just the slower one.
func TestUnknownAssetStillGetsAClock(t *testing.T) {
	f := vuln("CVE-2026-42", func(f *finding.Finding) { f.Threat.KEV = true })
	lane := Select([]finding.Finding{f}, nil, nil, DefaultPolicy(), now)
	if len(lane.Entries) != 1 {
		t.Fatalf("a KEV finding on an unplaced asset is still urgent, got %d", len(lane.Entries))
	}
	if got := lane.Entries[0].DueAt.Sub(now); got != 72*time.Hour {
		t.Fatalf("window = %s, want the internal 72h", got)
	}
}

func TestLoadLedgerAcceptsBothShapes(t *testing.T) {
	list := `[{"key":"a|CVE-1|p","state":"mitigated","by":"sam","note":"ingress withdrawn"}]`
	l, err := LoadLedger(strings.NewReader(list))
	if err != nil {
		t.Fatalf("array form: %v", err)
	}
	if l["a|CVE-1|p"].By != "sam" {
		t.Fatalf("array form lost the entry: %+v", l)
	}

	object := `{"a|CVE-1|p":{"state":"acknowledged","by":"dana"}}`
	l, err = LoadLedger(strings.NewReader(object))
	if err != nil {
		t.Fatalf("object form: %v", err)
	}
	if l["a|CVE-1|p"].Key != "a|CVE-1|p" {
		t.Fatalf("object form should backfill the key: %+v", l)
	}
}

func TestLoadLedgerEmptyIsNotAnError(t *testing.T) {
	l, err := LoadLedger(strings.NewReader("  \n"))
	if err != nil || len(l) != 0 {
		t.Fatalf("empty ledger = %v, %v", l, err)
	}
}

// The three rejections all protect the same thing: a decision somebody can be
// asked about later.
func TestLoadLedgerRejectsUnaccountableEntries(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"unsigned", `[{"key":"k","state":"mitigated"}]`, "no owner"},
		{"open-ended acceptance", `[{"key":"k","state":"accepted","by":"dana"}]`, "no expiry"},
		{"unknown state", `[{"key":"k","state":"wontfix","by":"dana"}]`, "only records"},
		{"keyless", `[{"state":"mitigated","by":"dana"}]`, "no key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := LoadLedger(strings.NewReader(c.body))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// An image is as exposed as the most exposed thing running it, so a KEV finding
// on a registry image deployed behind an ingress gets the short clock — and the
// containment advice names the workload, not the image.
func TestImageInheritsTheExposureOfWhatRunsIt(t *testing.T) {
	image := &asset.Asset{ID: "img", Kind: asset.KindContainerImage}
	running := &asset.Asset{
		ID: "ctr", Kind: asset.KindRunningContainer, Parents: []string{"img"},
		Workload: &asset.Workload{Namespace: "edge", ServiceAccount: "gateway", Exposure: asset.ExposureInternet},
	}
	f := vuln("CVE-2026-50", func(f *finding.Finding) { f.Threat.KEV = true })
	f.Asset = "img"

	lane := Select([]finding.Finding{f}, estate(image, running), nil, DefaultPolicy(), now)
	e := lane.Entries[0]
	if got := e.DueAt.Sub(now); got != 24*time.Hour {
		t.Fatalf("window = %s, want the 24h clock the deployment earns it", got)
	}
	if e.Owner != "gateway" {
		t.Fatalf("owner = %q, want the running workload's", e.Owner)
	}
	if !strings.Contains(e.Interim, "ingress") {
		t.Fatalf("interim = %q, want containment for the workload that is actually exposed", e.Interim)
	}
}

// The reverse: a cluster-internal deployment does not borrow urgency it has not
// earned, even when a sibling image is exposed.
func TestSiblingExposureDoesNotLeak(t *testing.T) {
	image := &asset.Asset{ID: "img", Kind: asset.KindContainerImage}
	internal := &asset.Asset{
		ID: "ctr", Kind: asset.KindRunningContainer, Parents: []string{"img"},
		Workload: &asset.Workload{Namespace: "batch", Exposure: asset.ExposureCluster},
	}
	exposed := &asset.Asset{
		ID: "other", Kind: asset.KindRunningContainer,
		Workload: &asset.Workload{Namespace: "edge", Exposure: asset.ExposureInternet},
	}
	f := vuln("CVE-2026-51", func(f *finding.Finding) { f.Threat.KEV = true })
	f.Asset = "img"

	lane := Select([]finding.Finding{f}, estate(image, internal, exposed), nil, DefaultPolicy(), now)
	if got := lane.Entries[0].DueAt.Sub(now); got != 72*time.Hour {
		t.Fatalf("window = %s, want 72h — an unrelated exposed workload is not this asset's exposure", got)
	}
}

// A deadline that moves when you look at it is not a deadline. With no recorded
// sighting, the clock starts at the scan, so re-running the command later
// surfaces the breach instead of resetting it.
func TestClockDoesNotResetOnRerun(t *testing.T) {
	a := workload(asset.ExposureInternet)
	a.CollectedAt = now.Add(-40 * time.Hour)
	f := vuln("CVE-2026-60", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FirstSeen = time.Time{}
	})

	lane := Select([]finding.Finding{f}, estate(a), nil, DefaultPolicy(), now)
	if lane.Entries[0].State != StateBreached {
		t.Fatalf("state = %q, want breached — the scan was 40h ago on a 24h clock", lane.Entries[0].State)
	}
}

func TestLastSeenBeatsCollectionTime(t *testing.T) {
	a := workload(asset.ExposureInternet)
	a.CollectedAt = now.Add(-100 * time.Hour)
	f := vuln("CVE-2026-61", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FirstSeen = time.Time{}
		f.LastSeen = now.Add(-2 * time.Hour)
	})
	lane := Select([]finding.Finding{f}, estate(a), nil, DefaultPolicy(), now)
	if got := lane.Entries[0].Remaining(now); got != 22*time.Hour {
		t.Fatalf("remaining = %s, want 22h", got)
	}
}

func TestHumanReadsLikeADeadline(t *testing.T) {
	cases := map[time.Duration]string{
		30 * time.Second: "30s",
		90 * time.Minute: "1h30m",
		24 * time.Hour:   "24h0m",
		72 * time.Hour:   "3d",
		495 * time.Hour:  "20d15h",
		-4 * time.Hour:   "4h0m",
	}
	for d, want := range cases {
		if got := human(d); got != want {
			t.Errorf("human(%s) = %q, want %q", d, got, want)
		}
	}
}

// Recording a decision needs the entry's key, so every entry carries it, in
// both the text and the JSON a person would copy it from.
func TestEveryEntryCarriesItsLedgerKey(t *testing.T) {
	f := vuln("CVE-2026-70", func(f *finding.Finding) { f.Threat.KEV = true })
	lane := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), nil, DefaultPolicy(), now)
	e := lane.Entries[0]
	if e.Key != f.Key() {
		t.Fatalf("key = %q, want %q", e.Key, f.Key())
	}
	if !strings.Contains(e.Describe(now), "ledger key: "+f.Key()) {
		t.Fatalf("Describe() does not print the ledger key:\n%s", e.Describe(now))
	}
	ledger := Ledger{e.Key: {Key: e.Key, State: StateMitigated, By: "sam", At: now}}
	if got := Select([]finding.Finding{f}, estate(workload(asset.ExposureInternet)), ledger, DefaultPolicy(), now).Entries[0].State; got != StateMitigated {
		t.Fatalf("a ledger entry using the printed key did not apply: state %q", got)
	}
}
