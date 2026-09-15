package correlate

import (
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/runtimeevent"
)

var (
	start = time.Date(2026, 9, 1, 9, 0, 0, 0, time.UTC)
	end   = start.Add(48 * time.Hour)
)

func testGraph() *asset.Graph {
	return &asset.Graph{Assets: []asset.Asset{
		{
			ID:   "container_image:sha256:abc",
			Kind: asset.KindContainerImage,
			Packages: []asset.Package{
				{ID: "img-log4j", Name: "log4j-core", Version: "2.14.1", Type: "java", Origin: asset.OriginImage,
					Locations: []string{"/opt/app/lib/log4j-core-2.14.1.jar"}},
				{ID: "img-zlib", Name: "zlib", Version: "1.2.11", Type: "rpm", Origin: asset.OriginImage,
					Locations: []string{"/usr/lib64/libz.so.1"}},
			},
		},
		{
			ID:      "running_container:pod-a",
			Kind:    asset.KindRunningContainer,
			Parents: []string{"container_image:sha256:abc"},
			Packages: []asset.Package{
				{ID: "rc-log4j", Name: "log4j-core", Version: "2.14.1", Type: "java", Origin: asset.OriginImage,
					Locations: []string{"/opt/app/lib/log4j-core-2.14.1.jar"}},
				{ID: "rc-zlib", Name: "zlib", Version: "1.2.11", Type: "rpm", Origin: asset.OriginImage,
					Locations: []string{"/usr/lib64/libz.so.1"}},
				{ID: "rc-requests", Name: "requests", Version: "2.19.1", Type: "python", Origin: asset.OriginDrift,
					Locations: []string{"/usr/lib/python3.9/site-packages/requests/__init__.py"}},
			},
		},
	}}
}

func batch(mod func(*runtimeevent.Batch)) runtimeevent.Batch {
	b := runtimeevent.Batch{
		SchemaVersion: runtimeevent.SchemaVersion,
		BatchID:       "b1",
		Agent: runtimeevent.AgentInfo{ID: "a1", Node: "n1", Mode: runtimeevent.ModeEnforce,
			Sensor: runtimeevent.SensorEBPF},
		WindowStart: start,
		WindowEnd:   end,
		Events: []runtimeevent.Event{
			{
				ID: "e1", Kind: runtimeevent.KindLibraryLoad, WallTime: start.Add(time.Minute),
				Subject: runtimeevent.Subject{AssetID: "running_container:pod-a"},
				Process: runtimeevent.Process{PID: 1, Comm: "java", Exe: "/usr/bin/java"},
				File:    &runtimeevent.FileEvent{Path: "/opt/app/lib/log4j-core-2.14.1.jar"},
			},
		},
	}
	if mod != nil {
		mod(&b)
	}
	return b
}

func findings() []finding.Finding {
	return []finding.Finding{
		{ID: "f-log4j", RuleID: "CVE-2021-44228", Asset: "container_image:sha256:abc",
			Package: &finding.PackageRef{PackageID: "img-log4j", Name: "log4j-core", Version: "2.14.1"}},
		{ID: "f-zlib", RuleID: "CVE-2022-37434", Asset: "container_image:sha256:abc",
			Package: &finding.PackageRef{PackageID: "img-zlib", Name: "zlib", Version: "1.2.11"}},
		{ID: "f-requests", RuleID: "CVE-2018-18074", Asset: "running_container:pod-a",
			Package: &finding.PackageRef{PackageID: "rc-requests", Name: "requests", Version: "2.19.1"}},
	}
}

func byID(fs []finding.Finding, id string) finding.Finding {
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	return finding.Finding{}
}

func TestEvidenceOnARunningContainerReachesTheImageItCameFrom(t *testing.T) {
	g := testGraph()
	res := Correlate(g, []runtimeevent.Batch{batch(nil)})
	got := res.Apply(findings())

	if r := byID(got, "f-log4j").Reachability; r != finding.ReachabilityLoaded {
		t.Fatalf("image finding reachability = %q, want %q: findings live on the image, evidence arrives for the container",
			r, finding.ReachabilityLoaded)
	}
	if ev := byID(got, "f-log4j").Evidence; len(ev) != 1 || ev[0].Kind != finding.EvidenceLoaded {
		t.Fatalf("evidence = %+v, want one loaded record", ev)
	}
}

func TestUnusedPackageIsDemotedOnlyAfterEnoughCleanCoverage(t *testing.T) {
	g := testGraph()
	res := Correlate(g, []runtimeevent.Batch{batch(nil)})
	if r := byID(res.Apply(findings()), "f-zlib").Reachability; r != finding.ReachabilityInstalled {
		t.Fatalf("reachability = %q, want %q after %s of clean coverage", r, finding.ReachabilityInstalled, end.Sub(start))
	}
}

func TestShortWindowLeavesReachabilityUnknown(t *testing.T) {
	g := testGraph()
	res := Correlate(g, []runtimeevent.Batch{batch(func(b *runtimeevent.Batch) {
		b.WindowEnd = b.WindowStart.Add(time.Hour)
	})})
	if r := byID(res.Apply(findings()), "f-zlib").Reachability; r != finding.ReachabilityUnobserved {
		t.Fatalf("reachability = %q, want %q: an hour of watching does not prove a package is unused", r, finding.ReachabilityUnobserved)
	}
}

func TestLossyWindowLeavesReachabilityUnknown(t *testing.T) {
	g := testGraph()
	res := Correlate(g, []runtimeevent.Batch{batch(func(b *runtimeevent.Batch) {
		b.Dropped = map[runtimeevent.EventKind]uint64{runtimeevent.KindFileOpen: 5000}
	})})
	if r := byID(res.Apply(findings()), "f-zlib").Reachability; r != finding.ReachabilityUnobserved {
		t.Fatalf("reachability = %q, want %q: the agent shed load, so silence proves nothing", r, finding.ReachabilityUnobserved)
	}
	if !res.Coverage["running_container:pod-a"].Lossy {
		t.Fatal("coverage not marked lossy")
	}
}

func TestNoAgentMeansUnobservedNotUnused(t *testing.T) {
	res := Correlate(testGraph(), nil)
	for _, f := range res.Apply(findings()) {
		if f.Reachability != finding.ReachabilityUnobserved {
			t.Fatalf("%s reachability = %q, want unobserved with no agent data", f.ID, f.Reachability)
		}
	}
}

func TestListeningSocketMarksTheFindingNetworkExposed(t *testing.T) {
	g := testGraph()
	b := batch(func(b *runtimeevent.Batch) {
		b.Events = append(b.Events, runtimeevent.Event{
			ID: "e2", Kind: runtimeevent.KindSocketListen, WallTime: start.Add(2 * time.Minute),
			Subject: runtimeevent.Subject{AssetID: "running_container:pod-a"},
			Process: runtimeevent.Process{PID: 1, Comm: "java", Exe: "/opt/app/lib/log4j-core-2.14.1.jar"},
			Socket:  &runtimeevent.SocketEvent{Protocol: "tcp", LocalPort: 8443},
		})
	})
	res := Correlate(g, []runtimeevent.Batch{b})
	f := byID(res.Apply(findings()), "f-log4j")
	if f.Reachability != finding.ReachabilityExposed {
		t.Fatalf("reachability = %q, want %q", f.Reachability, finding.ReachabilityExposed)
	}
	if f.Evidence[0].Kind != finding.EvidenceListening || f.Evidence[0].Port != 8443 {
		t.Fatalf("strongest evidence = %+v, want the listening socket first", f.Evidence[0])
	}
}

func TestDriftIsFlaggedOnFindings(t *testing.T) {
	g := testGraph()
	res := Correlate(g, []runtimeevent.Batch{batch(nil)})
	if !byID(res.Apply(findings()), "f-requests").Drift {
		t.Fatal("requests finding not marked as drift: it is in the live rootfs but not the image")
	}
	if byID(res.Apply(findings()), "f-zlib").Drift {
		t.Fatal("zlib finding marked as drift: it comes from the image")
	}
}

func TestRepeatedEventsAreCompactedWithCounts(t *testing.T) {
	g := testGraph()
	b := batch(func(b *runtimeevent.Batch) {
		for i := 0; i < 4; i++ {
			e := b.Events[0]
			e.ID = e.ID + string(rune('a'+i))
			e.WallTime = start.Add(time.Duration(i) * time.Hour)
			b.Events = append(b.Events, e)
		}
	})
	res := Correlate(g, []runtimeevent.Batch{b})
	ev := res.Evidence["running_container:pod-a|rc-log4j"]
	if len(ev) != 1 {
		t.Fatalf("evidence records = %d, want 1 compacted record", len(ev))
	}
	if ev[0].Count != 5 {
		t.Fatalf("count = %d, want 5", ev[0].Count)
	}
}

func TestUnattributableEventsAreCounted(t *testing.T) {
	g := testGraph()
	b := batch(func(b *runtimeevent.Batch) {
		b.Events[0].File.Path = "/tmp/something-not-in-any-package"
	})
	res := Correlate(g, []runtimeevent.Batch{b})
	if res.Unmatched["running_container:pod-a"] != 1 {
		t.Fatalf("unmatched = %v, want 1: unattributed events signal an inventory gap", res.Unmatched)
	}
}
