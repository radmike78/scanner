package explain

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/modelfile"
	"github.com/radmike78/scanner/pkg/plan"
)

func aiImage(a *asset.Asset) {
	a.Packages = append(a.Packages,
		asset.Package{Name: "torch", Version: "2.1.0+cu118", Type: "python"},
		asset.Package{Name: "vllm", Version: "0.4.0", Type: "python"},
		asset.Package{Name: "langchain_core", Version: "0.2.1", Type: "python"},
		asset.Package{Name: "requests", Version: "2.31.0", Type: "python"})
	a.Facts = &asset.Facts{PackageManagers: []string{"dnf"}, Models: []modelfile.File{
		{Path: "models/embed.safetensors", Size: 440 << 20, Format: "safetensors", Risk: modelfile.DataOnly},
		{Path: "models/classifier.pkl", Size: 2048, Format: "Python pickle", Risk: modelfile.CanRunCode, Inspected: true},
		{Path: "models/from-hub.pt", Size: 9 << 30, Format: "PyTorch model (pickle)", Risk: modelfile.CanRunCode, Note: "It is too large for Krino to read."},
		{Path: "models/backdoored.pkl", Size: 95, Format: "Python pickle", Risk: modelfile.RunsCommands, Inspected: true, Suspicious: []string{"posix.system"}},
	}}
}

func TestAnAIWorkloadIsDescribedAndItsModelFilesJudged(t *testing.T) {
	r := buildOn(t, aiImage, vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", nil))
	if len(r.AI) != 1 || !r.Targets[0].AI {
		t.Fatalf("AI workloads = %+v", r.AI)
	}
	w := r.AI[0]
	if !strings.HasPrefix(w.What, "This image serves AI models") || !strings.Contains(w.What, "4 model files") {
		t.Errorf("what = %q", w.What)
	}
	soft := strings.Join(w.Software, " | ")
	for _, must := range []string{"vLLM", "PyTorch", "(2.1.0+cu118)", "agents on top of language models"} {
		if !strings.Contains(soft, must) {
			t.Errorf("software %q is missing %q", soft, must)
		}
	}
	if strings.Contains(soft, "2.31.0") {
		t.Error("an ordinary library is listed as AI software")
	}
	// The dangerous file leads, in the list and in what to check.
	if w.RunsCommands != 1 || w.CanRunCode != 2 || r.Counts.UnsafeModels != 1 {
		t.Errorf("counts = runs %d, can %d, report %d", w.RunsCommands, w.CanRunCode, r.Counts.UnsafeModels)
	}
	first := w.Models[0]
	if first.Path != "models/backdoored.pkl" || first.Verdict != "Yes, and this one would" || !strings.Contains(first.Detail, "posix.system") {
		t.Errorf("first model = %+v", first)
	}
	if last := w.Models[len(w.Models)-1]; last.Risk != modelfile.DataOnly || last.Verdict != "No" || last.Size != "440 MB" {
		t.Errorf("last model = %+v", last)
	}
	for _, m := range w.Models {
		if m.Path == "models/from-hub.pt" && (m.Verdict != "Yes. This one was not checked" || m.Size != "9.0 GB") {
			t.Errorf("unread model = %+v", m)
		}
		if m.Path == "models/classifier.pkl" && m.Verdict != "Yes. Nothing dangerous was seen in it" {
			t.Errorf("read model = %+v", m)
		}
	}
	check := strings.Join(w.Check, "\n")
	for _, must := range []string{"1 model file would run commands when loaded: models/backdoored.pkl", "as you would malware",
		"A further 2 model files are in a format that can run code", "1 could not be read", "not proof they are safe", "safetensors, GGUF or ONNX",
		"No signature was found for any of the 4 model files", "default user is root"} {
		if !strings.Contains(check, must) {
			t.Errorf("what to check is missing %q:\n%s", must, check)
		}
	}
	if !strings.HasPrefix(w.Check[0], "1 model file would run commands") {
		t.Errorf("the dangerous file is not the first thing to check: %q", w.Check[0])
	}
	// The review leads with it, and says what a scan of an image alone
	// cannot see instead of passing it.
	if c := w.Review[0]; c.Status != AIActNow || c.Label != "Act now" || c.Layer != "Supply chain" {
		t.Errorf("first row of the review = %+v", c)
	}
	for title, want := range map[string]AIStatus{
		"Models are signed, and unchanged since":        AIAttention,
		"Prompts and answers are checked (guardrails)":  AIUnknown,
		"What a model can make it do is limited":        AIUnknown,
		"It is contained":                               AIAttention,
		"Only the right callers can reach it":           AIUnknown,
		"No known vulnerabilities that need fixing now": AIInPlace,
	} {
		if got := row(w, title); got.Status != want {
			t.Errorf("%q is %q, want %q: %s", title, got.Status, want, got.Finding)
		}
	}
	if row(w, "It holds no more access than it needs").Title != "" || row(w, "Where it can connect is limited").Title != "" {
		t.Error("an image scanned on its own is judged on cluster settings nobody read")
	}
	asks := ""
	for _, q := range w.Ask {
		asks += q.Layer + ": " + q.Question + "\n"
	}
	for _, must := range []string{"Monitoring: Are prompts, tool calls and answers recorded", "Human operations: Who can stop it", "wait for a person to approve",
		"Authorization and commitment: ", "Workflow composition: Is there a limit", "Instructions: ", "Model: Has the model been tested with hostile input"} {
		if !strings.Contains(asks, must) {
			t.Errorf("the questions are missing %q:\n%s", must, asks)
		}
	}
	// It is the first thing the report says.
	if !strings.HasPrefix(r.Takeaways[0], "1 AI model file would run commands the moment an application loads it") {
		t.Errorf("takeaways = %v", r.Takeaways)
	}

	var page, text strings.Builder
	if err := WriteHTML(&page, r, 10); err != nil {
		t.Fatal(err)
	}
	if err := WriteText(&text, r, 3); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{`data-tab="ai"`, `id="ai"`, "AI workloads", "models/backdoored.pkl", "Can loading it run code?", "Krino does not test how a model behaves", "Security review", `class="r-act_now"`, "Krino cannot see this",
		"What a scan cannot see: ask whoever runs it", "Open Secure AI Alliance", "Coalition for Secure AI", "Signed?", `href="#ai">AI workload</a>`} {
		if !strings.Contains(page.String(), must) {
			t.Errorf("the page is missing %q", must)
		}
	}
	if !strings.Contains(text.String(), "AI WORKLOADS") || !strings.Contains(text.String(), "would run commands when loaded") {
		t.Errorf("the summary does not mention the AI workload:\n%s", text.String())
	}

	// A model asked about the report is told about the workload, without
	// the file names unless names are being sent.
	_, hidden, err := AskPreview(r, Question{Text: "Is this image risky?"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hidden, `"ai_workloads"`) || !strings.Contains(hidden, "would run commands when loaded") || strings.Contains(hidden, "backdoored") {
		t.Errorf("what a model is sent about the AI workload:\n%s", hidden[:min(len(hidden), 1500)])
	}
	_, named, _ := AskPreview(r, Question{Text: "Is this image risky?"}, true)
	if !strings.Contains(named, "models/backdoored.pkl") {
		t.Error("with names sent, the model file is not named")
	}
}

func row(w AIWorkload, title string) AICheck {
	for _, c := range w.Review {
		if c.Title == title {
			return c
		}
	}
	return AICheck{}
}

// aiCluster is a model server and, optionally, a guardrail beside it.
func aiCluster(t *testing.T, server func(*asset.Workload), guardNamespace string) *Report {
	t.Helper()
	wl := &asset.Workload{Namespace: "assistants", Name: "llm", Exposure: asset.ExposureInternet,
		NetworkSelection: &asset.NetworkSelection{},
		Identity:         &asset.Identity{ServiceAccount: "default", Known: true}}
	if server != nil {
		server(wl)
	}
	g := &asset.Graph{Assets: []asset.Asset{
		{ID: img, Kind: asset.KindContainerImage, Name: "registry.example/ai/llm:1", User: "1001",
			Source:   asset.Source{Reference: "registry.example/ai/llm:1", Digest: "sha256:" + strings.Repeat("a", 64)},
			Packages: []asset.Package{{Name: "vllm", Version: "0.4.0", Type: "python"}, {Name: "mcp", Version: "1.2.0", Type: "python"}}},
		{ID: "pod-llm", Kind: asset.KindRunningContainer, Name: "llm-1", Parents: []string{img}, Workload: wl},
	}}
	if guardNamespace != "" {
		g.Assets = append(g.Assets,
			asset.Asset{ID: "img-guard", Kind: asset.KindContainerImage, Name: "registry.example/ai/guard:1", User: "1001",
				Source:   asset.Source{Reference: "registry.example/ai/guard:1", Digest: "sha256:" + strings.Repeat("b", 64)},
				Packages: []asset.Package{{Name: "nemoguardrails", Version: "0.9.0", Type: "python"}}},
			asset.Asset{ID: "pod-guard", Kind: asset.KindRunningContainer, Name: "guard-1", Parents: []string{"img-guard"},
				Workload: &asset.Workload{Namespace: guardNamespace, Name: "guard", Exposure: asset.ExposureCluster}})
	}
	p := plan.Build(plan.Input{Graph: g, Policy: plan.DefaultPolicy(), Now: now})
	return Build(Input{Scope: "cluster", Graph: g, Plan: p, Now: now})
}

func workload(t *testing.T, r *Report, image string) AIWorkload {
	t.Helper()
	for _, w := range r.AI {
		if strings.Contains(w.Target, image) {
			return w
		}
	}
	t.Fatalf("no AI workload for %s in %+v", image, r.AI)
	return AIWorkload{}
}

// With the cluster scanned, the review judges how the workload is set up:
// what it can reach, what it holds, how it is contained, and whether a
// guardrail runs beside it.
func TestAnAIWorkloadIsReviewedWhereItRuns(t *testing.T) {
	loose := aiCluster(t, func(w *asset.Workload) {
		w.Privileged, w.RunAsRoot, w.Secrets = true, true, []string{"hub-token", "db-password"}
		w.Identity = &asset.Identity{ServiceAccount: "llm-runner", TokenMounted: true, Known: true,
			Risks: []string{"can read every Secret in namespace assistants"}}
	}, "")
	w := workload(t, loose, "llm")
	for title, want := range map[string]struct {
		status AIStatus
		says   string
	}{
		"It is contained":                              {AIAttention, "runs privileged (that is control of the node) and runs as root"},
		"It holds no more access than it needs":        {AIAttention, "It is given 2 secrets. Its service account (llm-runner) can read every Secret in namespace assistants."},
		"Where it can connect is limited":              {AIAttention, "No network policy limits where it can connect."},
		"Only the right callers can reach it":          {AIAttention, "reachable from the internet"},
		"Prompts and answers are checked (guardrails)": {AIAttention, "or in any other image running in its namespace"},
		"What a model can make it do is limited":       {AIAttention, "Model Context Protocol"},
	} {
		got := row(w, title)
		if got.Status != want.status || !strings.Contains(got.Finding, want.says) {
			t.Errorf("%q = %q %q, want %q saying %q", title, got.Status, got.Finding, want.status, want.says)
		}
		if got.Guidance == "" || got.Do == "" {
			t.Errorf("%q does not say what to do or where the control comes from: %+v", title, got)
		}
	}
	if w.Tally != "6 need attention · 1 Krino cannot see · 1 in place" {
		t.Errorf("tally = %q", w.Tally)
	}
	if !strings.Contains(strings.Join(w.Check, "\n"), "No guardrail software was found in this image, or in any other image running in its namespace") {
		t.Errorf("the missing guardrail is not among the things to check: %v", w.Check)
	}
	// Names from the cluster do not leave the machine unless allowed.
	_, hidden, err := AskPreview(loose, Question{Text: "What should I fix first?"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hidden, "llm-runner") || strings.Contains(hidden, "assistants") || !strings.Contains(hidden, `"security_review"`) || !strings.Contains(hidden, "questions_a_scan_cannot_answer") {
		t.Errorf("what a model is sent about the review:\n%s", hidden[:min(len(hidden), 2500)])
	}

	tight := aiCluster(t, func(w *asset.Workload) {
		w.Exposure, w.NetworkSelection = asset.ExposureCluster, &asset.NetworkSelection{Egress: 1}
	}, "assistants")
	w = workload(t, tight, "llm")
	for title, want := range map[string]AIStatus{
		"It is contained":                              AIInPlace,
		"It holds no more access than it needs":        AIInPlace,
		"Where it can connect is limited":              AIPresent,
		"Only the right callers can reach it":          AIPresent,
		"Prompts and answers are checked (guardrails)": AIPresent,
	} {
		if got := row(w, title); got.Status != want {
			t.Errorf("%q = %q, want %q: %s", title, got.Status, want, got.Finding)
		}
	}
	if g := row(w, "Prompts and answers are checked (guardrails)"); !strings.Contains(g.Finding, "a guardrail runs in the same namespace: registry.example/ai/guard:1") || !strings.Contains(g.Do, "cannot see whether this workload's requests are sent through it") {
		t.Errorf("guardrail beside it = %+v", g)
	}
	// The guardrail image is itself described, and a guardrail in another
	// namespace is not counted as this workload's.
	// The workload with more to act on is listed first.
	if len(tight.AI) != 2 || !strings.Contains(tight.AI[0].Target, "llm") {
		t.Errorf("order = %s, %s", tight.AI[0].Target, tight.AI[1].Target)
	}
	if g := workload(t, tight, "guard"); !strings.Contains(g.What, "This image is a guardrail") || row(g, "Prompts and answers are checked (guardrails)").Status != AIPresent {
		t.Errorf("guardrail image = %+v", g)
	}
	elsewhere := aiCluster(t, nil, "other-team")
	if g := row(workload(t, elsewhere, "llm"), "Prompts and answers are checked (guardrails)"); g.Status != AIAttention {
		t.Errorf("a guardrail in another namespace was counted: %+v", g)
	}
	// Policies read in full, and none selects it: that is known, not unknown.
	g := &asset.Graph{Assets: []asset.Asset{
		{ID: img, Kind: asset.KindContainerImage, Name: "registry.example/ai/llm:1", User: "1001", Packages: []asset.Package{{Name: "vllm", Version: "0.4.0", Type: "python"}}},
		{ID: "pod", Kind: asset.KindRunningContainer, Name: "llm-1", Parents: []string{img}, Workload: &asset.Workload{Namespace: "a", Name: "llm"}},
	}}
	for read, want := range map[bool]AIStatus{true: AIAttention, false: AIUnknown} {
		rep := Build(Input{Scope: "cluster", Graph: g, Plan: plan.Build(plan.Input{Graph: g, Policy: plan.DefaultPolicy(), Now: now}), PoliciesRead: read, Now: now})
		if got := row(rep.AI[0], "Where it can connect is limited"); got.Status != want {
			t.Errorf("policies read %v: %q %s", read, got.Status, got.Finding)
		}
	}
	// Permission rules that were not read are said to be unknown.
	blind := aiCluster(t, func(w *asset.Workload) {
		w.Identity, w.NetworkSelection = &asset.Identity{ServiceAccount: "default"}, nil
	}, "")
	w = workload(t, blind, "llm")
	if row(w, "It holds no more access than it needs").Status != AIUnknown || row(w, "Where it can connect is limited").Status != AIUnknown {
		t.Errorf("unread cluster settings were judged: %+v", w.Review)
	}
}

// A model file is compared with the signature shipped beside it.
func TestModelSignaturesAreComparedWithTheFiles(t *testing.T) {
	sum := func(c string) string { return strings.Repeat(c, 64) }
	sig := modelfile.Signature{Path: "models/sentiment/model.sig", Model: "sentiment", Method: "files", WithKey: true, Resources: []modelfile.Resource{
		{Name: "model.safetensors", Algorithm: "sha256", Digest: sum("1")},
		{Name: "config.json", Algorithm: "sha256", Digest: sum("2")},
	}}
	with := func(digest string, extra ...modelfile.File) func(*asset.Asset) {
		return func(a *asset.Asset) {
			a.Facts = &asset.Facts{ModelSignatures: []modelfile.Signature{sig}, Models: append([]modelfile.File{
				{Path: "models/sentiment/model.safetensors", Size: 1 << 20, Format: "safetensors", Risk: modelfile.DataOnly, SHA256: digest}}, extra...)}
		}
	}
	const title = "Models are signed, and unchanged since"
	clean := vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", nil)

	r := buildOn(t, with(sum("1")), clean)
	got := row(r.AI[0], title)
	if got.Status != AIPresent || !strings.Contains(got.Finding, "Every model file is listed in a signature and matches it") ||
		!strings.Contains(got.Do, "It did not check who signed it (it was made with a key and names no one)") || r.Counts.ChangedModels != 0 {
		t.Errorf("matching signature = %+v", got)
	}
	if m := r.AI[0].Models[0]; m.Signed != "Yes, and it matches. The signer was not checked" || m.SHA256 != sum("1") {
		t.Errorf("model = %+v", m)
	}

	r = buildOn(t, with(sum("9")), clean)
	got = row(r.AI[0], title)
	if got.Status != AIActNow || !strings.Contains(got.Finding, "1 model file is different from what the signature in the image says was signed: models/sentiment/model.safetensors") ||
		r.Counts.ChangedModels != 1 || !strings.HasPrefix(r.Takeaways[0], "1 AI model file is different from what the signature shipped with it says was signed") {
		t.Errorf("changed model = %+v, takeaways %v", got, r.Takeaways)
	}
	_, hidden, _ := AskPreview(r, Question{Text: "Is the model safe?"}, false)
	if strings.Contains(hidden, "sentiment") || !strings.Contains(hidden, "1 model file is different from what the signature in the image says was signed.") {
		t.Errorf("what a model is sent about a changed file:\n%s", hidden[:min(len(hidden), 1500)])
	}

	r = buildOn(t, with(sum("1"), modelfile.File{Path: "models/other.gguf", Size: 4 << 30, Format: "GGUF", Risk: modelfile.DataOnly, SHA256: sum("3")}), clean)
	got = row(r.AI[0], title)
	if got.Status != AIAttention || !strings.Contains(got.Finding, "1 of the 2 model files has a signature that matches. 1 has no signature.") {
		t.Errorf("partly signed = %+v", got)
	}
}

func TestAnOrdinaryImageIsNotAnAIWorkload(t *testing.T) {
	r := buildOn(t, func(a *asset.Asset) {
		a.Packages = append(a.Packages, asset.Package{Name: "requests", Version: "2.31.0", Type: "python"}, asset.Package{Name: "api", Version: "1.0", Type: "python"})
	}, vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", nil))
	if len(r.AI) != 0 || r.Targets[0].AI || r.Counts.UnsafeModels != 0 {
		t.Errorf("AI = %+v", r.AI)
	}
	var page strings.Builder
	if err := WriteHTML(&page, r, 10); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.String(), `data-tab="ai"`) || strings.Contains(page.String(), `id="ai"`) {
		t.Error("the page has an AI tab for an image that is not an AI workload")
	}

	// A model server that is a program, not a Python package, is seen from
	// how the image starts. An application that only calls a hosted model
	// is described as that.
	for name, tc := range map[string]struct {
		change func(*asset.Asset)
		want   string
	}{
		"ollama": {func(a *asset.Asset) {
			a.Config = &asset.ImageConfig{Entrypoint: []string{"/bin/ollama"}, Cmd: []string{"serve"}}
		}, "serves AI models"},
		"client only": {func(a *asset.Asset) {
			a.Packages = append(a.Packages, asset.Package{Name: "openai", Version: "1.30.0", Type: "python"})
		}, "built on AI models"},
		"models only": {func(a *asset.Asset) {
			a.Facts = &asset.Facts{Models: []modelfile.File{{Path: "m.gguf", Size: 4 << 30, Format: "GGUF", Risk: modelfile.DataOnly}}}
		}, "contains AI model files"},
		"java": {func(a *asset.Asset) {
			a.Packages = append(a.Packages, asset.Package{Name: "dev.langchain4j:langchain4j", Version: "0.31.0", Type: "java"})
		}, "built on AI models"},
	} {
		r := buildOn(t, tc.change, vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", nil))
		if len(r.AI) != 1 || !strings.Contains(r.AI[0].What, tc.want) {
			t.Errorf("%s: %+v", name, r.AI)
		}
	}
}

// Kernel headers in an image match every kernel advisory. They are the
// host's to fix and are kept out of the headline and off the page.
func TestThousandsOfKernelHeaderFindingsDoNotBuryTheRest(t *testing.T) {
	fs := []finding.Finding{vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", urgent)}
	for i := 0; i < MaxNoAction+200; i++ {
		id := "CVE-2025-" + strings.Repeat("0", 0) + itoa(10000+i)
		fs = append(fs, vuln(id, "linux-libc-dev", "5.15.0-1", "5.15.0-9", func(f *finding.Finding) {
			f.Package.Type = "deb"
		}))
	}
	r := buildOn(t, func(a *asset.Asset) { a.Platform.Distro, a.Platform.DistroVersion = "ubuntu", "22.04" }, fs...)
	if r.Counts.ByBucket[NoAction] != MaxNoAction+200 {
		t.Fatalf("no action = %d; this test needs the kernel headers to be excluded", r.Counts.ByBucket[NoAction])
	}
	if !strings.Contains(r.Headline, ": 1 known vulnerability found") {
		t.Errorf("headline = %q", r.Headline)
	}
	joined := strings.Join(r.Takeaways, "\n")
	if !strings.Contains(joined, "A further 500 are in Linux kernel headers") || strings.Contains(joined, "need no action here.") && strings.Contains(joined, "500 need no action") {
		t.Errorf("takeaways = %v", r.Takeaways)
	}
	var page strings.Builder
	if err := WriteHTML(&page, r, 10); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(page.String(), `<article class="vuln no_action"`); n != MaxNoAction {
		t.Errorf("%d no-action vulnerabilities spelled out, want %d", n, MaxNoAction)
	}
	if !strings.Contains(page.String(), "200 further vulnerabilities") {
		t.Error("the page does not say how many were left out")
	}
}

func itoa(n int) string {
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
