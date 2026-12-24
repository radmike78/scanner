package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/correlate"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/model"
	"github.com/radmike78/scanner/pkg/plan"
	"github.com/radmike78/scanner/pkg/playbook"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/threat"
)

// assessCmd is the whole path in one command: scan what was named, decide
// what matters, and explain it. It exists because the pieces were already
// here (scan, plan, brief) but reaching an explanation took three commands,
// a bundle file and a finding ID, and the default output of the first one
// was a thousand-row table.
//
// It only reads. It pulls images, reads a cluster through a read-only
// integration when asked, and writes its report and nothing else.
func assessCmd(args []string) error { return assess(args, assessRun{}) }

// assessRun lets something other than the command line run an assessment:
// the console, which wants the report itself and not a printed summary.
type assessRun struct {
	// ctx stops the scan when it is cancelled. Nil means it runs to the end.
	ctx context.Context
	// log receives the progress lines. Nil means the terminal.
	log io.Writer
	// done, when set, is given the finished report in place of printing
	// it. The bundle and playbooks asked for have been written by then.
	done func(*plain.Report) error
}

func assess(args []string, run assessRun) error {
	fs := flag.NewFlagSet("assess", flag.ContinueOnError)
	clusterName := fs.String("cluster", "", "assess every image running in this cluster integration (krino integrate list)")
	registryName := fs.String("registry", "", "assess the images in this registry integration")
	acceptedFile := fs.String("accepted", "", "a file of accepted risks: vulnerabilities somebody has decided to live with until a date (default: the list krino accept and the console keep, when there is one; none to use none)")
	includePolicies := fs.Bool("include-network-policies", false, "with --cluster, also read which network policies select each workload; the credential needs permission to list them, which the standard reader grant does not include")
	path := fs.String("file", "", "integrations file")
	reportPath := fs.String("report", "krino-report.html", "write the full explained report here as one HTML page (empty to skip)")
	format := fs.String("format", "text", "what to print: text (a summary) or json (the whole report)")
	output := fs.String("output", "", "also write the scan bundle here, for krino plan, brief, verify and explain")
	mission := fs.String("mission", "", "how much these workloads matter to the organisation when nothing says: low, medium or high")
	top := fs.Int("top", 5, "how many fixes and vulnerabilities the printed summary explains")
	failOn := fs.String("fail-on", "", "exit non-zero when anything is in this decision or a more urgent one: fix_now, fix_soon")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	offline := fs.Bool("offline", false, "use only cached advisory data")
	platform := fs.String("platform", "", "platform to select from a multi-architecture image (default linux/amd64)")
	maxImages := fs.Int("max-images", 0, "assess at most this many images (default: all for images and clusters, 20 for a registry)")
	checkProvenance := fs.Bool("provenance", true, "check signatures and attestations for each image")
	redhatUnfixed := fs.Bool("redhat-unfixed", true, "also report what Red Hat has not fixed, deferred or will not fix, for Red Hat-family images")
	username := fs.String("username", "", "registry username, for images named on the command line")
	passwordStdin := fs.Bool("password-stdin", false, "read the registry password from stdin")
	authFile := fs.String("auth-file", "", "Docker config.json or Podman auth.json to read credentials from")
	pullSecret := fs.String("pull-secret", "", "Kubernetes image pull secret to read credentials from")
	anonymous := fs.Bool("anonymous", false, "ignore stored credentials and pull anonymously")
	alert := fs.Bool("alert", false, "afterwards, tell the places alerts go (krino alert list) about what needs someone now, and open the tickets that are not open yet")
	ansibleDir := fs.String("ansible", "", "also write Ansible playbooks here for the fixes Krino can automate: each updates only the affected packages in an image, proves it, and publishes nothing unless told to")
	modelName := fs.String("model", "", "your own AI model connection to use with --chat or --model-explain (krino integrate add model ...); no model is used unless named")
	chat := fs.Bool("chat", false, "with --model, open the report on this machine with a box for asking the model about what it shows; nothing is sent until you ask")
	modelExplain := fs.Bool("model-explain", false, "with --model, also have the model explain the most urgent vulnerabilities and save that in the report, below Krino's own explanation")
	modelMax := fs.Int("model-max", 0, "with --model-explain, how many vulnerabilities to ask about, most urgent first (default: the connection's setting, or 20)")
	modelPreview := fs.Bool("model-preview", false, "with --model, print exactly what would be sent to the model and send nothing")
	chatAddr := fs.String("chat-addr", "127.0.0.1:0", "with --chat, the address on this machine to serve the report on")
	nowFlag := fs.String("now", "", "evaluate deadlines at this time (RFC3339), for reports and tests")
	var skipNS, k8s multiFlag
	fs.Var(&skipNS, "skip-namespace", "with --cluster, leave out images that only run in this namespace (repeatable)")
	fs.Var(&k8s, "k8s", "Kubernetes objects exported as JSON (kubectl get ... -o json), to judge exposure for images named on the command line; repeatable")

	// Images and flags may come in any order: people type the image first.
	var images []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		images = append(images, fs.Arg(0))
		rest = fs.Args()[1:]
	}

	sources := 0
	for _, set := range []bool{len(images) > 0, *clusterName != "", *registryName != ""} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return fmt.Errorf("usage: krino assess IMAGE [IMAGE...] | --cluster NAME | --registry NAME   (name exactly one thing to assess)")
	}
	switch *mission {
	case "", "low", "medium", "high":
	default:
		return fmt.Errorf("--mission must be low, medium or high")
	}
	var threshold plain.Bucket
	switch *failOn {
	case "":
	case "fix_now", "fix_soon":
		threshold = plain.Bucket(*failOn)
	default:
		return fmt.Errorf("--fail-on must be fix_now or fix_soon")
	}
	if *format != "text" && *format != "json" {
		return fmt.Errorf("unknown format %q", *format)
	}
	now := time.Now().UTC()
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fmt.Errorf("--now: %w", err)
		}
		now = t.UTC()
	}
	ctx := run.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	log := run.log
	if log == nil {
		log = os.Stderr
	} else {
		fs.SetOutput(log)
	}

	// Work out what to pull, and with which credentials.
	type target struct {
		ref   string         // what to pull
		name  string         // what to call it in the report
		orig  string         // the reference a pod asked for, for matching
		chain authn.Keychain // nil: use the shared keychain
	}
	var (
		targets []target
		scope   string
		shared  authn.Keychain
		objects *kube.Objects
		preGaps []string
		// policiesRead is whether the network policies were read in full.
		policiesRead bool
		integErr     error
	)
	st := integrationStore(*path)

	// A model is used only when one is named. The connection is resolved
	// before anything is scanned, so a wrong name or an unsafe address is
	// reported straight away and not after a long scan.
	if (*modelPreview || *chat || *modelExplain) && *modelName == "" {
		return fmt.Errorf("--chat, --model-explain and --model-preview need --model NAME (add one with: krino integrate add model NAME ...)")
	}
	if *modelName != "" && !*chat && !*modelExplain && !*modelPreview {
		return fmt.Errorf("say how to use the model: --chat to ask it questions in the report, or --model-explain to save its explanation of the most urgent vulnerabilities in the report (--model-preview shows what would be sent)")
	}
	var chatLn net.Listener
	if *chat {
		// Opened before the scan, so an address that cannot be used is
		// reported straight away.
		ln, err := chatListen(*chatAddr)
		if err != nil {
			return err
		}
		chatLn = ln
		defer ln.Close()
	}
	var (
		modelClient model.Client
		modelOpt    plain.EnrichOptions
	)
	if *modelName != "" {
		c, opt, err := modelFor(st, *modelName)
		if err != nil {
			return err
		}
		if *modelMax > 0 {
			opt.Max = *modelMax
		}
		modelClient, modelOpt = c, opt
	}
	all, integErr := st.List()
	if integErr != nil && (*clusterName != "" || *registryName != "") {
		return integErr
	}

	switch {
	case *clusterName != "":
		in, err := st.Get(*clusterName)
		if err != nil {
			return err
		}
		conn, err := integrate.Connect(ctx, in)
		if err != nil {
			return err
		}
		rep, err := integrate.CheckCluster(ctx, conn.Client)
		if err != nil {
			return err
		}
		for _, l := range rep.Summary() {
			fmt.Fprintln(log, l)
		}
		if !rep.Ready() {
			return fmt.Errorf("not assessing %s: required read permissions are missing (krino integrate check %s shows which; krino integrate grant %s prints what an administrator can apply)", in.Name, in.Name, in.Name)
		}
		collect := integrate.Collect
		if *includePolicies {
			collect = integrate.CollectWithPolicies
		}
		inv, err := collect(ctx, conn.Client)
		if err != nil {
			return err
		}
		preGaps = append(preGaps, inv.Gaps...)
		// A list that was refused or cut short is not evidence that no
		// policy applies, so it does not count as read.
		policiesRead = *includePolicies && !slices.ContainsFunc(inv.Gaps, func(g string) bool { return strings.Contains(g, "network policy coverage") })
		objects = inv.Objects
		running := filterImages(inv.Images, skipNS)
		for _, img := range running {
			targets = append(targets, target{ref: img.PullRef(), name: img.Ref, orig: img.Ref})
		}
		scope = fmt.Sprintf("Cluster %s", in.Name)
		if shared, _, err = (registry.Auth{Integrations: integrate.Keychain(ctx, all)}).Keychain(); err != nil {
			return err
		}
	case *registryName != "":
		in, err := st.Get(*registryName)
		if err != nil {
			return err
		}
		if shared, _, err = (registry.Auth{Integrations: integrate.Keychain(ctx, all)}).Keychain(); err != nil {
			return err
		}
		d, err := integrate.Discover(ctx, in, all, shared)
		if err != nil {
			return err
		}
		fmt.Fprintf(log, "%s (%s): %d repositories, %d image(s) from the chosen tags\n", in.Name, d.Provider, len(d.Repositories), len(d.Images))
		preGaps = append(preGaps, d.Gaps...)
		for _, img := range d.Images {
			name := img.Repository
			if len(img.Tags) > 0 {
				name += ":" + img.Tags[0]
			}
			targets = append(targets, target{ref: img.Ref(), name: name})
		}
		scope = fmt.Sprintf("Registry %s", in.Name)
		if *maxImages == 0 {
			*maxImages = 20
		}
	default:
		auth := registry.Auth{Username: *username, AuthFile: *authFile, PullSecret: *pullSecret, Anonymous: *anonymous}
		if *passwordStdin {
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
			if err != nil {
				return fmt.Errorf("reading password from stdin: %w", err)
			}
			if len(raw) > 65536 {
				return fmt.Errorf("registry password input exceeds 64 KiB")
			}
			auth.Password = strings.TrimRight(string(raw), "\r\n")
		}
		if integErr == nil && len(all) > 0 {
			auth.Integrations = integrate.Keychain(ctx, all)
		}
		for _, ref := range images {
			// An image saved to a file needs no registry credentials.
			if _, local := collect.ArchivePath(ref); local {
				targets = append(targets, target{ref: ref, name: ref})
				continue
			}
			kc, _, err := auth.KeychainFor(ref, false)
			if err != nil {
				return err
			}
			targets = append(targets, target{ref: ref, name: ref, chain: kc})
		}
		scope = images[0]
		if len(images) > 1 {
			scope = fmt.Sprintf("%d images", len(images))
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("nothing to assess: no images were found")
	}
	if *maxImages > 0 && len(targets) > *maxImages {
		preGaps = append(preGaps, fmt.Sprintf("%d of %d images were not assessed (--max-images %d)", len(targets)-*maxImages, len(targets), *maxImages))
		fmt.Fprintf(log, "assessing the first %d of %d images (--max-images)\n", *maxImages, len(targets))
		targets = targets[:*maxImages]
	}

	intel := threat.LoadWith(ctx, threat.Options{KEV: threat.KEVURL, EPSS: threat.EPSSURL, EUVD: threat.EUVDURL, Offline: *offline, Dir: *dbDir})
	fmt.Fprintln(log, intel.Summary())
	an := &analyser{dbDir: *dbDir, offline: *offline, maxAge: 24 * time.Hour, intel: intel, cveRecords: true,
		provenance: *checkProvenance, keychain: shared, log: log, redhatVEX: *redhatUnfixed}

	b := &bundle.Bundle{}
	var matched []finding.Finding
	failed := 0
	for i, t := range targets {
		fmt.Fprintf(log, "\n[%d/%d] %s\n", i+1, len(targets), t.name)
		kc := shared
		if t.chain != nil {
			kc = t.chain
			an.keychain = kc
		}
		a, findings, err := scanImage(ctx, an, kc, t.ref, *platform)
		if err != nil {
			failed++
			fmt.Fprintf(log, "  could not scan: %v\n", err)
			preGaps = append(preGaps, fmt.Sprintf("%s was not scanned: %v", t.name, err))
			continue
		}
		fmt.Fprintf(log, "  %d package(s), %d finding(s)\n", len(a.Packages), len(findings))
		if t.orig != "" {
			a.Source.Reference = t.orig // pods are matched by the reference they asked for
		} else if a.Source.Reference == "" || t.name != t.ref {
			a.Source.Reference = t.name
		}
		b.Graph.Assets = append(b.Graph.Assets, *a)
		matched = append(matched, findings...)
	}
	if len(b.Graph.Assets) == 0 {
		return fmt.Errorf("none of the %d image(s) could be scanned", len(targets))
	}
	b.Findings = matched

	// Where each image runs is what turns "a flaw exists" into "it can be
	// reached": attach it when the cluster was read or exports were given.
	if objects != nil {
		n := len(b.Graph.Assets)
		for i := 0; i < n; i++ {
			img := b.Graph.Assets[i]
			kube.Attach(&b.Graph, &img, objects)
		}
	}
	if len(k8s) > 0 {
		if err := attachCluster(b, k8s); err != nil {
			return err
		}
	}

	corr := correlate.Correlate(&b.Graph, nil)
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, prioritize.DefaultPolicy())
	b.Findings, b.Feeds = scored, an.states()

	// Vulnerabilities somebody has accepted for now are left out of the
	// plan and the counts, and listed in the report on their own. The
	// bundle keeps every finding: what was found does not depend on what
	// was decided about it.
	var risks []accept.Risk
	if path, said := acceptedFor(*acceptedFile); path != "" {
		var err error
		if risks, err = accept.Read(path); err != nil {
			return fmt.Errorf("--accepted: %w", err)
		}
		if said != "" {
			fmt.Fprintln(log, said)
		}
	}
	scored, covered, lapsed := accept.Split(scored, risks, &b.Graph, now)

	pol := plan.DefaultPolicy()
	pol.Mission = *mission
	p := plan.Build(plan.Input{Findings: scored, Graph: &b.Graph, Candidates: b.Candidates, Policy: pol, Now: now})

	if *clusterName != "" || *registryName != "" {
		scope = fmt.Sprintf("%s (%s)", scope, pluralImages(countImages(&b.Graph)))
	}
	rep := plain.Build(plain.Input{Scope: scope, Findings: scored, Graph: &b.Graph, Plan: p, Feeds: b.Feeds, Gaps: preGaps, PoliciesRead: policiesRead, Now: now, Accepted: covered, Lapsed: lapsed})

	// Krino's decisions are already made by this point; the model adds an
	// explanation beside them.
	if modelClient != nil {
		client, opt := modelClient, modelOpt
		d := client.Describe()
		if *modelPreview {
			line := strings.Repeat("-", 60)
			fmt.Printf("Nothing has been sent. This is what would go to %s (%s, model %s).\n", d.Host, d.Provider, d.Model)
			if *modelExplain {
				system, user, count, err := plain.Preview(rep, opt)
				if err != nil {
					return err
				}
				fmt.Printf("\n=== --model-explain: %d request(s), one per vulnerability, most urgent first ===\n\n", count)
				fmt.Printf("PART 1: the standing instruction, the same every time\n%s\n%s\n\n", line, system)
				fmt.Printf("PART 2: the evidence for one vulnerability (this is the first)\n%s\n%s\n", line, user)
			}
			if *chat || !*modelExplain {
				q := plain.Question{Text: "Explain this more simply"}
				if len(rep.Vulns) > 0 {
					q.ID = rep.Vulns[0].ID
				}
				system, user, err := plain.AskPreview(rep, q, opt.SendNames)
				if err != nil {
					return err
				}
				fmt.Printf("\n=== --chat: one request each time you ask a question, and none until you do ===\n\n")
				fmt.Printf("PART 1: the standing instruction, the same every time\n%s\n%s\n\n", line, system)
				fmt.Printf("PART 2: what the report shows about the vulnerability you are reading, and your question\n(this example asks \"%s\" about the most urgent one)\n%s\n%s\n", q.Text, line, user)
			}
			return nil
		}
		if *modelExplain {
			fmt.Fprintf(log, "\nasking %s (%s at %s) to explain the most urgent vulnerabilities\n", d.Model, d.Provider, d.Host)
			ctx2, cancel := context.WithTimeout(ctx, 20*time.Minute)
			use := plain.Enrich(ctx2, rep, client, opt)
			cancel()
			fmt.Fprintf(log, "model: %d asked, %d answered, %d declined, %d discarded, %d failed\n", use.Asked, use.Answered, use.Declined, use.Discarded, use.Failed)
			for _, n := range use.Notes {
				fmt.Fprintln(log, "  "+n)
			}
		}
	}

	if *output != "" {
		if err := fileguard.Replace(*output, b.Write); err != nil {
			return err
		}
		fmt.Fprintf(log, "\nbundle written to %s\n", *output)
	}
	if *reportPath != "" {
		if err := fileguard.Replace(*reportPath, func(w io.Writer) error { return plain.WriteHTML(w, rep, 10) }); err != nil {
			return err
		}
	}
	var wrote playbook.Result
	if *ansibleDir != "" {
		wrote = playbook.Render(rep, now)
		// Private to the person who ran the scan: the files name their
		// images and what is wrong with them.
		if err := os.MkdirAll(*ansibleDir, 0o700); err != nil {
			return err
		}
		for _, f := range wrote.Files {
			data := f.Data
			if err := fileguard.Replace(filepath.Join(*ansibleDir, f.Name), func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(log)
	if run.done != nil {
		return run.done(rep)
	}

	switch *format {
	case "json":
		if err := writeJSON(rep); err != nil {
			return err
		}
	default:
		if err := plain.WriteText(os.Stdout, rep, *top); err != nil {
			return err
		}
		if *reportPath != "" {
			fmt.Printf("\nFull report, every vulnerability explained: %s\n", *reportPath)
		}
		if *ansibleDir != "" {
			switch n := len(wrote.Playbooks); {
			case n == 0:
				fmt.Printf("\nNo fix here can be carried out by a playbook. %s says why.\n", filepath.Join(*ansibleDir, "README.md"))
			default:
				fmt.Printf("\nAnsible: %d playbook(s) written to %s. Krino has not run them. Read %s first.\n", n, *ansibleDir, filepath.Join(*ansibleDir, "README.md"))
				for _, name := range wrote.Playbooks {
					fmt.Printf("  ansible-playbook %s\n", filepath.Join(*ansibleDir, name))
				}
			}
			if n := len(wrote.Skipped); n > 0 {
				fmt.Printf("%d other fix(es) need a person: the README lists them.\n", n)
			}
		}
	}

	if *alert {
		kind := "image"
		switch {
		case *clusterName != "":
			kind = "cluster"
		case *registryName != "":
			kind = "registry"
		}
		if err := alertAfter(rep, scope, kind, log); err != nil {
			return err
		}
	}
	if chatLn != nil {
		sig, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		err := serveChatOn(sig, chatLn, rep, modelClient, modelOpt.SendNames, log)
		stop()
		if err != nil {
			return err
		}
	}

	if threshold != "" {
		// A model file that would run commands is as urgent as anything
		// with a CVE number.
		n := rep.Counts.ByBucket[plain.FixNow] + rep.Counts.UnsafeModels + rep.Counts.ChangedModels + rep.Counts.Credentials + rep.Counts.SignsOfHarm
		if threshold == plain.FixSoon {
			n += rep.Counts.ByBucket[plain.FixSoon]
		}
		var models []string
		if m := rep.Counts.UnsafeModels; m > 0 {
			models = append(models, fmt.Sprintf("%d AI model file(s) that would run commands when loaded", m))
		}
		if m := rep.Counts.ChangedModels; m > 0 {
			models = append(models, fmt.Sprintf("%d AI model file(s) that differ from what their signature says was signed", m))
		}
		if m := rep.Counts.SignsOfHarm; m > 0 {
			models = append(models, fmt.Sprintf("%d sign(s) that something was put in an image to do harm", m))
		}
		if m := rep.Counts.Credentials; m > 0 {
			models = append(models, fmt.Sprintf("%d credential(s) stored in an image", m))
		}
		if len(models) > 0 {
			return fmt.Errorf("%d item(s) at or above %q, including %s", n, threshold.Label(), strings.Join(models, " and "))
		}
		if n > 0 {
			return fmt.Errorf("%d vulnerabilit(ies) at or above %q", n, threshold.Label())
		}
		if len(rep.Gaps) > 0 {
			return fmt.Errorf("part of the scan could not be read, so it has not passed: %s", rep.Gaps[0])
		}
		if m := rep.Counts.UnreadModels; m > 0 {
			// A model file that can run code and was not read is a part
			// of the image that was not checked, like any other gap.
			return fmt.Errorf("%d AI model file(s) can run code when loaded and could not be read, so the scan has not passed", m)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d image(s) could not be scanned; the report lists them", failed)
	}
	return nil
}

func countImages(g *asset.Graph) int {
	n := 0
	for _, a := range g.Assets {
		if a.Kind == asset.KindContainerImage {
			n++
		}
	}
	return n
}

func pluralImages(n int) string {
	if n == 1 {
		return "1 image"
	}
	return fmt.Sprintf("%d images", n)
}
