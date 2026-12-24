// Command krino scans container images, ranks what it finds, and tests the
// fix: it pulls an image over the OCI distribution spec, inventories its
// packages, matches them against advisory data, and can build and run a
// candidate with the fix applied to show whether the upgrade still works.
//
// Running-container, VM and runtime-agent collection are designed but not
// built yet; see docs/roadmap.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/absorb"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/assistant"
	"github.com/radmike78/scanner/pkg/autofix"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/github"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/plan"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/provenance"
	"github.com/radmike78/scanner/pkg/rebase"
	"github.com/radmike78/scanner/pkg/reeval"
	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/report"
	"github.com/radmike78/scanner/pkg/threat"
	"github.com/radmike78/scanner/pkg/urgent"
	"github.com/radmike78/scanner/pkg/verify"
)

var version = "0.0.1-dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "krino:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return fmt.Errorf("a subcommand is required")
	}
	switch args[0] {
	case "stage-workload":
		return rolloutCmd(args[1:])
	case "sbom":
		return sbomCmd(os.Stdout, args[1:])
	case "capture-dpkg":
		return captureDebian(args[1:])
	case "rehearse":
		return rehearsal(os.Stdout, args[1:])
	case "image-review":
		return reviewImage(os.Stdout, args[1:])
	case "qualify-guest":
		return qualifyGuest(os.Stdout, args[1:])
	case "package-lab":
		return packageLab(args[1:])
	case "lab-preflight":
		return labPreflight(args[1:])
	case "assure-images":
		return assureImages(args[1:])
	case "attest-images":
		return attestImages(args[1:])
	case "inventory-oci":
		return inventoryOCI(args[1:])
	case "device-report":
		return deviceReport(args[1:])
	case "console-state":
		return consoleState(args[1:])
	case "console":
		return serveConsole(args[1:])
	case "engine-check":
		return engineCheck(os.Stdout, os.Stderr, args[1:])
	case "poam":
		return poamCmd(args[1:])
	case "attach-evidence":
		return attachCmd(args[1:])
	case "research-diff":
		return researchDiff(os.Stdout, args[1:])
	case "research-signals":
		fs := flag.NewFlagSet("research-signals", flag.ContinueOnError)
		custodian := fs.String("catalog-signer", "", "approved catalog custodian SPKI SHA-256")
		research := fs.String("research-sha256", "", "expected research revision in a signed exchange")
		cache := fs.String("acquire-dir", "", "connected Linux staging only, private catalog directory for approved public pins")
		kev := fs.String("kev", "", "approved local KEV file")
		epss := fs.String("epss", "", "approved local EPSS file")
		k := fs.String("kev-sha256", "", "approved KEV digest")
		e := fs.String("epss-sha256", "", "approved EPSS digest")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("expected research JSON on stdin")
		}
		var input io.Reader = os.Stdin
		if *custodian != "" || *research != "" {
			if *k != "" || *e != "" || (*cache == "" && (*kev == "" || *epss == "")) {
				return errors.New("signed catalog exchange requires both local files or a cache and no pin overrides")
			}
			var err error
			input, *k, *e, err = report.OpenCatalogExchange(input, *custodian, *research, time.Now())
			if err != nil {
				return err
			}
		}
		if *cache != "" {
			if *kev != "" || *epss != "" {
				return errors.New("choose local files or explicitly pinned acquisition")
			}
			var err error
			*kev, *epss, err = threat.CacheCatalogs(context.Background(), *cache, *k, *e)
			if err != nil {
				return err
			}
		}
		return report.StageSignals(context.Background(), input, os.Stdout, *kev, *k, *epss, *e)
	case "import-results":
		return importResultsCmd(os.Stdout, args[1:])
	case "report":
		return reportCmd(os.Stdout, args[1:])
	case "verify-model":
		return verifyModelCmd(args[1:])
	case "tasks":
		return tasks(os.Stdout, args[1:])
	case "assess":
		return assessCmd(args[1:])
	case "ui":
		return uiCmd(args[1:])
	case "scan":
		for _, a := range args[1:] {
			if a == "--cluster" || strings.HasPrefix(a, "--cluster=") || a == "-cluster" {
				return clusterScan(args[1:])
			}
			if a == "--registry" || strings.HasPrefix(a, "--registry=") || a == "-registry" {
				return registryScan(args[1:])
			}
		}
		return scan(args[1:])
	case "falco-export":
		return falcoCmd(args[1:])
	case "operator":
		return operatorCmd(args[1:])
	case "admit":
		return admitCmd(args[1:])
	case "integrate":
		return integrateCmd(args[1:])
	case "autofix":
		return autofixCmd(args[1:])
	case "fix-libraries":
		return fixLibrariesCmd(args[1:])
	case "evidence":
		return evidenceCmd(args[1:])
	case "bom":
		return bomCmd(os.Stdout, args[1:])
	case "fix":
		return fixCmd(os.Stdout, args[1:])
	case "accept":
		return acceptCmd(os.Stdout, args[1:])
	case "alert":
		return alertCmd(os.Stdout, os.Stdin, args[1:])
	case "rebase-oci":
		return rebaseOCI(args[1:])
	case "rebase":
		return rebaseCmd(args[1:])
	case "absorb":
		return absorbCmd(args[1:])
	case "plan":
		return planCmd(args[1:])
	case "brief":
		return briefCmd(args[1:])
	case "provenance":
		return provenanceCmd(args[1:])
	case "urgent":
		return urgentCmd(args[1:])
	case "reeval":
		return reevalCmd(args[1:])
	case "triage":
		return triage(args[1:])
	case "verify":
		return verifyFix(args[1:])
	case "feeds":
		return feeds(args[1:])
	case "explain":
		return explain(args[1:])
	case "validate":
		return validate(args[1:])
	case "version":
		fmt.Println(version)
		return nil
	case "-h", "--help", "help":
		if len(args) > 1 && args[1] == "all" {
			writeUsage(os.Stderr)
			return nil
		}
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func usage() {
	writeShortUsage(os.Stderr)
}

// writeShortUsage is what a person sees first: the few commands most
// people need, each with what it is for. The full list is one command away.
func writeShortUsage(w io.Writer) {
	fmt.Fprint(w, `krino finds what is wrong in container images, says what matters, and fixes it.

Start here
  krino ui                        Everything below, in your browser: scan, read the report, fix.
  krino assess IMAGE              Scan an image and explain what was found, in plain language.
                                  Also: krino assess --registry NAME, krino assess --cluster NAME.

Fix
  krino fix IMAGE                 List the fixes Krino can carry out. --step N carries one out:
                                  a fixed image beside yours, scanned again as proof.
  krino fix-libraries --bundle FILE --dir DIR
                                  Change library versions where the application is built from,
                                  or propose the change as a pull request.

Decide and tell
  krino accept add ...            Accept a risk until a date. Scans list it apart.
  krino alert add NAME ...        Where to tell people, or open a ticket, about what needs
                                  someone now. krino assess IMAGE --alert sends it.

Report
  krino evidence --bundle FILE --out DIR
                                  Papers for auditors: FedRAMP, EU Cyber Resilience Act, PCI DSS.
  krino bom --bundle FILE         Everything the scan found installed, as CycloneDX or SPDX.

Set up
  krino integrate add KIND NAME   Connect a cluster, a registry, a repository or an AI model.
  krino ui user add NAME --role ROLE
                                  Let other people sign in to the console.

In a pipeline
  krino scan IMAGE --format sarif Findings for a pipeline, without the explanation.
  krino admit                     Refuse unscanned or vulnerable images at a cluster's door.

Krino needs no root, and publishes and deploys nothing. Everything the console
does can be done from here: docs/console-and-command-line.md lists each task both ways.

  krino help all                  Every command.
  krino COMMAND --help            The options of one command.
  docs/guide.md                   The guide.
`)
}

func writeUsage(w io.Writer) {
	fmt.Fprint(w, `krino — scan container images, rank what matters, and test the fix

Start here:
  krino assess    IMAGE [IMAGE...] | --registry NAME | --cluster NAME
                  (IMAGE can be docker-archive:FILE, an image saved with "podman save")
                  scans, decides what needs fixing, and explains every vulnerability
                  in plain language (summary on screen, full report in krino-report.html)
                  add --ansible DIR to write Ansible playbooks for the fixes Krino can automate
                  add --model NAME --chat to open the report with a box for asking your own
                  AI model about what it shows (krino integrate add model NAME ...)
  krino ui        the same in your browser: name something to scan, read the explained
                  report, and press a button to carry out a fix. Runs as you on this
                  machine only, never as root, and publishes nothing
  krino ui user add NAME --role admin|user|auditor|ROLE
                  let other people sign in, each allowed exactly what you choose. Three
                  roles are built in; make more with krino ui role add, or give one person
                  more with krino ui user allow (krino ui permissions lists what there is)
  krino ui provider add NAME --type TYPE --group GROUP=ROLE
                  let people sign in with what you already use: OpenID Connect, SAML or
                  LDAP. Types: entra, google, aws, cognito, okta, keycloak, active-directory,
                  oidc, saml, ldap. Or set one up on the Administration page
  krino ui group add NAME --role ROLE --member NAME --follow PROVIDER=GROUP
                  give a role to a whole group at once: Krino accounts, and everyone in
                  a group in your directory or identity provider, kept in step with it
  krino fix       IMAGE [--step N] [--keep DIR] [--log] [--build-option OPT]...
                  lists the fixes Krino can carry out for an image; with --step N it carries
                  one out, as "Fix this now" does in the console: a fixed image beside the one
                  you have, scanned again to prove it. Needs Ansible and Podman; never root
  krino accept    add --vulnerability ID --reason WHY --owner WHO --until DATE [--where IMAGE] [--package NAME]
  krino accept    list [--format text|json] | remove ID
                  risks somebody has decided to live with until a date. krino assess and the
                  console read the same list, leave them out of the plan and list them apart
  krino alert     add NAME --kind slack|teams|webhook|jira|servicenow [--address URL] [--project KEY]
                  [--table NAME] [--user NAME] (--secret-file FILE | --secret-stdin) [--on-urgent] [--on-new]
  krino alert     list | test NAME | remove NAME
                  where to tell people about what needs someone now, and where to open
                  tickets. krino assess ... --alert tells them; so does the console
  krino ui settings [set --idle-minutes N --session-hours N --min-password N --wrong-tries N --sync-minutes N]
  krino ui activity [--last N] [--format text|csv|json]
  krino ui repeat add (IMAGE | --cluster NAME | --registry NAME) [--every day|week] | list | remove ID
  krino ui papers [set --fedramp-class b|c|d|none --fedramp-package-uri URL --product NAME --product-version V]
  krino ui papers evaluations FILE | aware CVE-ID WHEN
  krino ui scans  [--format text|csv|json]
                  what the console keeps, from a terminal: its sign-in settings, its record of
                  who did what, the scans that repeat, and what the auditor papers need

Everything else:
  krino console-state --config PATH preflight
  krino console-state --config PATH --tenant ID checkpoint
  krino console-state --config PATH --tenant ID --key PATH --archive PATH [--expect-sha256 HASH] backup|check|restore
  krino sbom generate|verify|compare|reassess [flags]  (local Syft inventory and private Cosign evidence)
  krino capture-dpkg --root ABSOLUTE_GUEST_ROOT --output NEW_FILE (Linux)
  krino rehearse [--mode assisted --state PRIVATE_DIR | --observations FILE] [--format json|before|after|recovery|dashboard]
  krino package-lab --state PRIVATE_DIR
  krino stage-workload --config PRIVATE_FILE --request PRIVATE_FILE [--messages]
  krino image-review --evidence DIR --tenant NAME --authority-sha256 HEX --recorder-sha256 HEX [--images DIR] [--expected-repair-sha256 HEX] [--format json|dashboard]
  krino qualify-guest (--evidence DIR --profile FILE | --observations FILE) [--format json|dashboard]
  krino lab-preflight --state PRIVATE_DIR
  krino assure-images --before DIR --after DIR --authority DIR --output NEWFILE
  krino attest-images --input DIR --seed FILE --reviewer PEM --output NEWFILE
  krino inventory-oci --platform linux/amd64 (--input ARCHIVE | --layout DIR) --manifest sha256:HEX --output NEW_FILE
  krino device-report --config ABSOLUTE_PATH --output NEW_FILE
  krino console   --config ABSOLUTE_PATH    (Linux loopback, mutual TLS)
  krino engine-check [--tools-dir ABSOLUTE_PATH] [--parallel N] [--progress]  (local version diagnostics only)
  krino poam --snapshot FILE --plan FILE --output NEW_FILE
  krino attach-evidence --snapshot FILE --input FILE --output NEW_FILE [--packages EXPORT] [--format xccdf|oval|ckl|oscal|poam --asset ID]
  krino research-diff --directory DIR --key PEM --prior HEX --next HEX
  krino research-signals [--acquire-dir DIR] [--kev FILE --kev-sha256 HEX] [--epss FILE --epss-sha256 HEX] < STAGED_JSON
  krino import-results --input FILE [--scanners LIST] [--output NEW_FILE] [--require-complete]
  krino report    (--snapshot FILE | --bundle FILE) [--previous FILE] [--application NAME] [--format json|html|csv|xlsx|sarif|dashboard] [--require-complete]
  krino verify-model --snapshot FILE --asset ID --model NAME --artifact FILE --envelope FILE --key FILE --builder ID --output NEW_FILE
  krino tasks     [QUERY | --all]
  krino scan      --cluster NAME [--output FILE] [--skip-namespace NS]... [--max-images N]
  krino scan --registry NAME --store DIR [--enforce] [--fail-on deny]
  krino falco-export --policy PATH --key PATH --input PATH
  krino operator [--once] [--interval 1m]
  krino admit --store DIR --tls-cert FILE --tls-key FILE [--enforce] [--block-on act|schedule|none] [--unscanned deny|warn|allow]
  krino integrate add KIND NAME [--endpoint URL] [--set k=v]... [--secret role=env:VAR|file:PATH]... [--secret-stdin role]
  krino integrate list | check NAME | grant NAME [--include-rbac] | remove NAME | kinds
  krino scan      IMAGE [--platform linux/amd64] [--db DIR] [--offline] [--format text|json|sarif] [--output FILE]
                  [--kev SRC] [--epss SRC] [--euvd SRC]
  krino autofix   IMAGE --candidate IMAGE --containerfile PATH
                  [--write DIR | --github owner/repo [--dry-run]] [--no-proof]
  krino fix-libraries --bundle FILE (--dir DIR [--write] | --repository NAME [--dry-run]
                  | --github owner/repo --file PATH... [--dry-run]) [--allow-major]
                  (--repository names a connection: krino integrate add github NAME)
  krino evidence  --bundle FILE --out DIR [--history FILE] [--accepted FILE] [--evaluations FILE]
                  [--fedramp-class b|c|d] [--fedramp-package-uri URI] [--product NAME] [--aware CVE=TIME]...
                  [--no-saved]  (uses what krino ui papers and the console's settings keep, unless told not to)
  krino bom       --bundle FILE [--format cyclonedx|spdx] [--output FILE]
  krino rebase-oci --tenant TEAM --input INPUTDIR --authority ED25519_PUBLIC_HEX [--profile-sha256 HEX] --output NEWDIR
  krino rebase    IMAGE --candidate IMAGE [--list-tags] [flags as for scan]
  krino absorb    BUNDLE BUNDLE [BUNDLE...]
  krino plan      --bundle FILE [--format text|markdown|json] [--mission low|medium|high] [--vex FILE --vex-author NAME]
                  [--import REPORT]... [--k8s FILE]... [--owners FILE] [--ledger FILE] [--fail-on act|attend|track*]
  krino brief     --bundle FILE --finding ID [--k8s FILE]... [--format text|json]
  krino provenance IMAGE [--signed-by REGEX --signed-by-issuer URL | --signing-key FILE]
  krino urgent    --bundle FILE [--ledger FILE] [--now RFC3339] [--fail-on-breach] [--format text|json]
  krino reeval    --store DIR [--db DIR] [--offline] [--fail-on-urgent] [--format text|json]
  krino triage    --bundle FILE [--policy FILE] [--format text|sarif|json] [--fail-on act_now|schedule] [--allow-gaps]
  krino verify   --bundle FILE --finding ID [--smoke-test CMD] [--network] [--dry-run] [--allow-rootful-podman]
  krino feeds    --bundle FILE [--due]
  krino feeds    [--kev official|FILE] [--epss official|FILE] [--kev-sha256 HEX] [--epss-sha256 HEX]
  krino explain  --bundle FILE [--about TEXT] [--question TEXT] [--include-suppressed]
  krino validate --bundle FILE
  krino version
`)
}

func triage(args []string) error {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to read")
	policyPath := fs.String("policy", "", "prioritization policy JSON (defaults built in)")
	format := fs.String("format", "text", "text, sarif or json")
	failOn := fs.String("fail-on", "", "exit non-zero when any finding lands in this action bucket (act_now, schedule)")
	allowGaps := fs.Bool("allow-gaps", false, "let --fail-on pass even when part of the inventory could not be read (an rpm database, an unverified pull). Off by default: an image that was not fully scanned has not passed")
	failStale := fs.Bool("fail-on-stale", false, "exit non-zero when the vulnerability data is past its staleness budget")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}

	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	policy := prioritize.DefaultPolicy()
	if *policyPath != "" {
		raw, err := os.ReadFile(*policyPath)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &policy); err != nil {
			return fmt.Errorf("decode policy: %w", err)
		}
	}

	corr := correlate.Correlate(&b.Graph, b.Batches)
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, policy)
	// Feed state is only assessed when the bundle recorded it. No recorded
	// state means this pipeline stage did not report on its data sources, which
	// is a different thing from data sources that never synced — and reporting
	// the second when we only know the first would cry wolf on every scan.
	var freshness *feed.Report
	if len(b.Feeds) > 0 {
		r := feed.Assess(feed.Recorded(feed.DefaultSources(), b.Feeds), b.Feeds, time.Now())
		freshness = &r
	}

	switch *format {
	case "text":
		estate := report.Survey(&b.Graph)
		plans := buildPlans(b, scored, corr)
		if err := report.WriteText(os.Stdout, report.Input{
			Findings: scored, Coverage: corr.Coverage, Feeds: freshness,
			Estate: &estate, Plans: plans,
		}); err != nil {
			return err
		}
	case "sarif":
		if err := writeJSON(report.BuildSARIF(scored, version)); err != nil {
			return err
		}
	case "json":
		if err := writeJSON(map[string]any{
			"estate":    report.Survey(&b.Graph),
			"summary":   report.Summarize(scored),
			"coverage":  corr.Coverage,
			"freshness": freshness,
			"findings":  scored,
		}); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	if *failStale {
		if freshness == nil {
			return fmt.Errorf("--fail-on-stale: this bundle records no feed state, so data freshness cannot be verified")
		}
		if blocking := freshness.Blocking(); len(blocking) > 0 {
			return fmt.Errorf("%s", freshness.Summary())
		}
	}
	if *failOn != "" && !*allowGaps {
		if err := gapGate(b.Graph.Assets); err != nil {
			return err
		}
	}
	if *failOn != "" {
		s := report.Summarize(scored)
		switch *failOn {
		case "act_now":
			if s.Act > 0 {
				return fmt.Errorf("%d finding(s) require action", s.Act)
			}
		case "schedule":
			if s.Act+s.Schedule > 0 {
				return fmt.Errorf("%d finding(s) at or above schedule", s.Act+s.Schedule)
			}
		default:
			return fmt.Errorf("unknown --fail-on value %q", *failOn)
		}
	}
	return nil
}

// explain emits the grounded context an assistant answers from, plus the system
// prompt that constrains it. Keeping this a separate, inspectable artifact is
// deliberate: an operator can read exactly what would be sent to a model before
// wiring one up, and can pipe it into whichever model their organization allows
// rather than one this tool chose for them.
func explain(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to read")
	about := fs.String("about", "", "restrict context to a CVE, package or asset")
	question := fs.String("question", "", "the question to answer")
	withSuppressed := fs.Bool("include-suppressed", false, "include suppressed findings, for \"why am I not seeing X\" questions")
	limit := fs.Int("limit", assistant.DefaultMaxFindings, "maximum findings to include")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}
	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	policy := prioritize.DefaultPolicy()
	corr := correlate.Correlate(&b.Graph, b.Batches)
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, policy)

	pack := assistant.Build(scored, &b.Graph, corr.Coverage, assistant.PolicyCard{
		ActThreshold:      policy.ActThreshold,
		ScheduleThreshold: policy.ScheduleThreshold,
		TrustVEX:          policy.TrustVEX,
		Weights: map[string]float64{
			"exploit":      policy.Weights.Exploit,
			"reachability": policy.Weights.Reachability,
			"exposure":     policy.Weights.Exposure,
			"impact":       policy.Weights.Impact,
		},
	}, assistant.Options{
		Question:          *question,
		Focus:             *about,
		MaxFindings:       *limit,
		IncludeSuppressed: *withSuppressed,
	})

	return writeJSON(map[string]any{
		"system_prompt": assistant.SystemPrompt,
		"tools":         assistant.Tools(),
		"context":       pack,
	})
}

// autofixCmd is the loop: quantify what a rebuild clears, prove the result
// still runs, and produce a reviewable change with the evidence attached. It
// writes a branch when asked and never merges anything.
func autofixCmd(args []string) error {
	fs := flag.NewFlagSet("autofix", flag.ContinueOnError)
	candidate := fs.String("candidate", "", "the newer base or rebuilt image to move to")
	cfPath := fs.String("containerfile", "", "the application's own Containerfile — the file whose FROM line changes")
	writeDir := fs.String("write", "", "write the proposed Containerfile, commit message and pull request body into this directory")
	noProof := fs.Bool("no-proof", false, "propose without building and running the candidate; the proposal is marked unproven")
	allowRootful := fs.Bool("allow-rootful-podman", false, "build under rootful podman. Off by default: the build runs the image under test, and with rootful podman its root is root on this machine — an administrator's decision, not a default")
	smoke := fs.String("smoke-test", "", "command to run inside the candidate during verification")
	requireClean := fs.Bool("require-clean-verify", false, "refuse to propose unless verification passed with no warnings")
	requireBaseline := fs.Bool("require-baseline", false, "refuse to propose when there was no runtime baseline to compare against")
	platform := fs.String("platform", "linux/amd64", "platform to select from a multi-architecture image")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	offline := fs.Bool("offline", false, "use only the archives already in --db")
	kevSrc := fs.String("kev", threat.KEVURL, "CISA KEV catalogue: a URL or a local file, empty to skip")
	epssSrc := fs.String("epss", threat.EPSSURL, "EPSS scores: a URL or a local file, empty to skip")
	euvdSrc := fs.String("euvd", threat.EUVDURL, "the EU Vulnerability Database's exploited list: a URL or a file saved by Krino, empty to skip")
	authFile := fs.String("auth-file", "", "Docker config.json or Podman auth.json")
	pullSecret := fs.String("pull-secret", "", "Kubernetes image pull secret")
	ghRepo := fs.String("github", "", "open a pull request against this repository, as owner/name")
	ghBase := fs.String("base-branch", "", "branch to open the pull request against (default: the repository's default branch)")
	ghTokenFile := fs.String("github-token-file", "", "file holding the GitHub token (default: $GITHUB_TOKEN or $GH_TOKEN)")
	ghAPI := fs.String("github-api", "", "GitHub API base URL, for GitHub Enterprise")
	ghDraft := fs.Bool("draft", false, "open the pull request as a draft")
	dryRun := fs.Bool("dry-run", false, "with --github, print what would be opened and stop")

	ref, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if ref == "" || *candidate == "" {
		return fmt.Errorf("usage: krino autofix IMAGE --candidate IMAGE --containerfile PATH")
	}
	if *cfPath == "" {
		return fmt.Errorf("--containerfile is required: rebasing means editing the file that names the base image")
	}
	ctx := context.Background()

	keychain, _, err := registry.Auth{AuthFile: *authFile, PullSecret: *pullSecret}.Keychain()
	if err != nil {
		return err
	}

	scanOne := func(ref string) (*asset.Asset, []finding.Finding, []feed.State, error) {
		a, err := collect.Image(ctx, ref, collect.Options{Platform: *platform, Keychain: keychain})
		if err != nil {
			return nil, nil, nil, err
		}
		ecos := match.EcosystemsFor(a)
		var feeds []feed.State
		if !*offline && len(ecos) > 0 {
			if feeds, err = match.Fetch(ctx, *dbDir, ecos, 24*time.Hour, nil); err != nil {
				return nil, nil, nil, err
			}
		}
		db, err := match.Load(*dbDir, ecos)
		if err != nil {
			return nil, nil, nil, err
		}
		graph := asset.Graph{Assets: []asset.Asset{*a}}
		corr := correlate.Correlate(&graph, nil)
		intel := threat.LoadWith(ctx, threat.Options{KEV: *kevSrc, EPSS: *epssSrc, EUVD: *euvdSrc, Offline: *offline, Dir: *dbDir})
		fmt.Fprintln(os.Stderr, intel.Summary())
		matched := db.Match(a)
		if err := db.Err(); err != nil {
			return nil, nil, nil, fmt.Errorf("advisory data: %w", err)
		}
		scored := prioritize.Apply(corr.Apply(intel.Apply(matched)), &graph, prioritize.DefaultPolicy())
		fmt.Fprintf(os.Stderr, "scanned %s: %d package(s), %d finding(s)\n", ref, len(a.Packages), len(scored))
		return a, scored, feeds, nil
	}

	fmt.Fprintln(os.Stderr, "1/4 quantify — scanning both images")
	current, currentFindings, feeds, err := scanOne(ref)
	if err != nil {
		return err
	}
	cand, candFindings, _, err := scanOne(*candidate)
	if err != nil {
		return err
	}

	in := autofix.Input{
		Current:           current,
		CurrentFindings:   currentFindings,
		Candidate:         cand,
		CandidateFindings: candFindings,
		ContainerfilePath: *cfPath,
		ScanSnapshot:      time.Now().UTC().Format(time.RFC3339),
	}
	if len(feeds) > 0 {
		in.FeedSnapshot = feeds[0].Snapshot
	}
	// With --github the Containerfile is read from the repository rather than
	// from this machine, so the change is computed against what is actually
	// there — and the blob sha makes the later commit conditional on it.
	var ghClient *github.Client
	var ghTarget github.Repo
	var expectedSHA string
	if *ghRepo != "" {
		ghTarget, err = github.ParseRepo(*ghRepo)
		if err != nil {
			return err
		}
		token := ""
		if *ghTokenFile != "" {
			raw, err := os.ReadFile(*ghTokenFile)
			if err != nil {
				return err
			}
			token = strings.TrimSpace(string(raw))
		}
		if ghClient, err = github.New(token, *ghAPI); err != nil {
			return err
		}
		file, err := ghClient.GetFile(ctx, ghTarget, *cfPath, *ghBase)
		if err != nil {
			return err
		}
		in.SourceContainerfile = file.Contents
		expectedSHA = file.SHA
		fmt.Fprintf(os.Stderr, "read %s from %s (%s)\n", *cfPath, ghTarget, file.SHA[:min(8, len(file.SHA))])
	} else {
		raw, err := os.ReadFile(*cfPath)
		if err != nil {
			return err
		}
		in.SourceContainerfile = string(raw)
	}

	gate := autofix.DefaultGate()
	gate.RequireProof = !*noProof
	gate.AllowWarnings = !*requireClean
	gate.RequireBaseline = *requireBaseline

	if !*noProof {
		fmt.Fprintln(os.Stderr, "2/4 prove — building and running the candidate")
		spec := verify.Spec{
			FindingID: "rebase-" + sanitize(cand.Source.Reference),
			BaseImage: ref,
			User:      current.User,
			Changes: []verify.Change{{
				Kind:         verify.ChangeBaseImage,
				NewBaseImage: cand.Source.Reference,
			}},
			SourceContainerfile: in.SourceContainerfile,
			AllowRootful:        *allowRootful,
		}
		if *smoke != "" {
			spec.SmokeTest = strings.Fields(*smoke)
		}
		if err := spec.Normalize(); err != nil {
			fmt.Fprintf(os.Stderr, "  cannot build a candidate: %v\n", err)
		} else {
			res, err := verify.Run(ctx, spec, verify.Podman{}, filepath.Join(".krino", "autofix"))
			if err != nil {
				return err
			}
			in.Verification = res
			fmt.Fprintf(os.Stderr, "  %s — %s\n", res.Verdict, res.Headline)
		}
	} else {
		fmt.Fprintln(os.Stderr, "2/4 prove — skipped by --no-proof; the proposal will be marked unproven")
	}

	fmt.Fprintln(os.Stderr, "3/4 decide")
	decision := autofix.Evaluate(in, gate)
	fmt.Fprintf(os.Stderr, "  %s\n", decision.Summary())

	if !decision.Proceed {
		fmt.Fprintln(os.Stderr, "\n4/4 propose — refused")
		for _, b := range decision.Blockers {
			fmt.Fprintf(os.Stderr, "  · %s\n", b)
		}
		return fmt.Errorf("no change proposed")
	}

	proposal, err := autofix.Propose(in, decision, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "4/4 propose")

	if ghClient != nil {
		labels := []string{"krino/autofix"}
		if proposal.Unproven {
			labels = append(labels, "krino/unproven")
		}
		req := github.OpenRequest{
			Repo:          ghTarget,
			Branch:        proposal.Branch,
			BaseBranch:    *ghBase,
			Path:          proposal.Path,
			Contents:      proposal.Contents,
			CommitMessage: proposal.CommitMessage,
			ExpectedSHA:   expectedSHA,
			Title:         proposal.Title,
			Body:          proposal.Body,
			Labels:        labels,
			Draft:         *ghDraft,
		}
		if *dryRun {
			fmt.Printf("would open a pull request against %s\n", ghTarget)
			fmt.Printf("  branch:  %s → %s\n", req.Branch, orDefault(*ghBase, "the default branch"))
			fmt.Printf("  file:    %s (replacing blob %s)\n", req.Path, expectedSHA)
			fmt.Printf("  title:   %s\n", req.Title)
			fmt.Printf("  labels:  %s\n\n%s\n", strings.Join(labels, ", "), req.Body)
			return nil
		}
		res, err := ghClient.Open(ctx, req)
		if err != nil {
			return err
		}
		if res.Created {
			fmt.Printf("opened %s\n", res.URL)
		} else {
			fmt.Printf("%s — %s\n", res.URL, res.Note)
		}
		fmt.Printf("  rollback: %s@%s\n", proposal.Rollback.PreviousRef, proposal.Rollback.PreviousDigest)
		fmt.Println("  nothing was merged, and nothing will be: review and merge it yourself")
		return nil
	}

	if *writeDir == "" {
		fmt.Printf("%s\n\n%s\n", proposal.Title, proposal.Body)
		return nil
	}
	if err := writeProposal(*writeDir, proposal); err != nil {
		return err
	}
	fmt.Printf("proposal written to %s\n", *writeDir)
	fmt.Printf("  branch:        %s\n", proposal.Branch)
	fmt.Printf("  title:         %s\n", proposal.Title)
	fmt.Printf("  rollback:      %s@%s\n", proposal.Rollback.PreviousRef, proposal.Rollback.PreviousDigest)
	fmt.Printf("\nReview %s, then:\n", filepath.Join(*writeDir, "Containerfile"))
	fmt.Printf("  cp %s %s\n", filepath.Join(*writeDir, "Containerfile"), proposal.Path)
	fmt.Printf("  git checkout -b %s && git commit -F %s\n", proposal.Branch, filepath.Join(*writeDir, "COMMIT_MSG.txt"))
	return nil
}

// rebaseCmd answers the question a rebuild is actually asking: if this image
// were built on a newer base, what would it fix and what would it bring with
// it? Both sides are pulled and matched, because a newer tag is not reliably a
// better one and inferring that from version strings is guessing.
func rebaseCmd(args []string) error {
	fs := flag.NewFlagSet("rebase", flag.ContinueOnError)
	candidate := fs.String("candidate", "", "the image to compare against, usually the same application rebuilt on a newer base")
	listTags := fs.Bool("list-tags", false, "list the tags this repository publishes and stop")
	platform := fs.String("platform", "linux/amd64", "platform to select from a multi-architecture image")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	offline := fs.Bool("offline", false, "use only the archives already in --db")
	maxAge := fs.Duration("max-db-age", 24*time.Hour, "re-download an advisory archive older than this")
	kevSrc := fs.String("kev", threat.KEVURL, "CISA KEV catalogue: a URL or a local file, empty to skip")
	epssSrc := fs.String("epss", threat.EPSSURL, "EPSS scores: a URL or a local file, empty to skip")
	euvdSrc := fs.String("euvd", threat.EUVDURL, "the EU Vulnerability Database's exploited list: a URL or a file saved by Krino, empty to skip")
	authFile := fs.String("auth-file", "", "Docker config.json or Podman auth.json")
	pullSecret := fs.String("pull-secret", "", "Kubernetes image pull secret")
	format := fs.String("format", "text", "text or json")

	ref, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if ref == "" {
		return fmt.Errorf("usage: krino rebase IMAGE --candidate IMAGE")
	}
	ctx := context.Background()

	keychain, _, err := registry.Auth{AuthFile: *authFile, PullSecret: *pullSecret}.Keychain()
	if err != nil {
		return err
	}

	if *listTags {
		tags, err := rebase.Tags(ctx, ref, keychain)
		if err != nil {
			return err
		}
		for _, t := range tags {
			fmt.Println(t)
		}
		return nil
	}
	if *candidate == "" {
		return fmt.Errorf("--candidate is required: name the image to compare against, or use --list-tags to see what the repository publishes")
	}

	scanOne := func(ref string) (*asset.Asset, []finding.Finding, error) {
		a, err := collect.Image(ctx, ref, collect.Options{Platform: *platform, Keychain: keychain})
		if err != nil {
			return nil, nil, err
		}
		ecos := match.EcosystemsFor(a)
		if !*offline && len(ecos) > 0 {
			if _, err := match.Fetch(ctx, *dbDir, ecos, *maxAge, nil); err != nil {
				return nil, nil, err
			}
		}
		db, err := match.Load(*dbDir, ecos)
		if err != nil {
			return nil, nil, err
		}
		graph := asset.Graph{Assets: []asset.Asset{*a}}
		corr := correlate.Correlate(&graph, nil)
		intel := threat.LoadWith(ctx, threat.Options{KEV: *kevSrc, EPSS: *epssSrc, EUVD: *euvdSrc, Offline: *offline, Dir: *dbDir})
		fmt.Fprintln(os.Stderr, intel.Summary())
		matched := db.Match(a)
		if err := db.Err(); err != nil {
			return nil, nil, fmt.Errorf("advisory data: %w", err)
		}
		scored := prioritize.Apply(corr.Apply(intel.Apply(matched)), &graph, prioritize.DefaultPolicy())
		fmt.Fprintf(os.Stderr, "scanned %s: %d package(s), %d finding(s)\n", ref, len(a.Packages), len(scored))
		return a, scored, nil
	}

	current, currentFindings, err := scanOne(ref)
	if err != nil {
		return err
	}
	cand, candFindings, err := scanOne(*candidate)
	if err != nil {
		return err
	}

	result := rebase.Compare(current, cand, currentFindings, candFindings)
	if *format == "json" {
		return writeJSON(result)
	}

	fmt.Fprintln(os.Stdout)
	fmt.Println(result.Summary())
	fmt.Printf("\n  clears %d · introduces %d · carried %d · packages changed %d, added %d, removed %d\n\n",
		len(result.Clears), len(result.Introduces), len(result.Carried),
		len(result.PackagesChanged), len(result.PackagesAdded), len(result.PackagesRemoved))

	print := func(label string, fs []finding.Finding, limit int) {
		if len(fs) == 0 {
			return
		}
		fmt.Printf("%s:\n", label)
		for i, f := range fs {
			if i == limit {
				fmt.Printf("  … and %d more\n", len(fs)-limit)
				break
			}
			pkg := "-"
			if f.Package != nil {
				pkg = f.Package.Name + " " + f.Package.Version
			}
			action := "unscored"
			if f.Score != nil {
				action = string(f.Score.Action)
			}
			fmt.Printf("  %-14s %-10s %s\n", f.RuleID, action, pkg)
		}
		fmt.Println()
	}
	print("Cleared by the rebuild", result.Clears, 15)
	print("Introduced by the rebuild", result.Introduces, 15)
	return nil
}

// absorbCmd reports whether the programme is keeping pace. When discovery is
// effectively unbounded, the backlog is a level set by two rates, and the ratio
// between them is the only honest health metric.
func absorbCmd(args []string) error {
	fs := flag.NewFlagSet("absorb", flag.ContinueOnError)
	format := fs.String("format", "text", "text or json")

	var paths []string
	var rest []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			rest = append(rest, a)
			continue
		}
		paths = append(paths, a)
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if len(paths) < 2 {
		return fmt.Errorf("usage: krino absorb OLDER.json NEWER.json [NEWER.json...] — two or more scan bundles, in any order")
	}

	var snaps []absorb.Snapshot
	for _, p := range paths {
		b, err := bundle.Load(p)
		if err != nil {
			return err
		}
		at := time.Time{}
		for _, a := range b.Graph.Assets {
			if a.CollectedAt.After(at) {
				at = a.CollectedAt
			}
		}
		if at.IsZero() {
			return fmt.Errorf("%s records no collection time, so it cannot be placed in a series", p)
		}
		snaps = append(snaps, absorb.Snapshot{At: at, Findings: b.Findings})
	}

	window := absorb.FromSnapshots(snaps)
	if *format == "json" {
		return writeJSON(window)
	}

	fmt.Println(window.Summary())
	fmt.Println()
	for _, d := range window.Deltas {
		fmt.Printf("  %s → %s: +%d created, -%d resolved, %d carried\n",
			d.From.Format("2006-01-02"), d.To.Format("2006-01-02"),
			len(d.Created), len(d.Resolved), len(d.Carried))
	}
	if window.Saturated() {
		fmt.Println("\nBelow 1.0 the backlog grows no matter how hard anyone works inside it.")
		fmt.Println("The levers that move this ratio are automation of the fix, raising the unit of")
		fmt.Println("work from findings to changes, and removing components rather than patching them.")
	}
	return nil
}

func fastLaneFlags(fs *flag.FlagSet) *urgent.Policy {
	p := urgent.DefaultPolicy()
	fs.DurationVar(&p.InternetWindow, "internet-window", p.InternetWindow, "fast-lane deadline for internet exposure")
	fs.DurationVar(&p.InternalWindow, "internal-window", p.InternalWindow, "fast-lane deadline for internal exposure")
	fs.Float64Var(&p.EPSSThreshold, "epss-threshold", p.EPSSThreshold, "EPSS threshold for internet exposure (0 disables this trigger)")
	fs.IntVar(&p.MaxLaneSize, "max-lane", p.MaxLaneSize, "flag an oversubscribed fast lane")
	return &p
}

// urgentCmd is the fast lane. It is a separate command from triage on purpose:
// the ordinary queue answers "what should we work on", and this answers "what
// is already being exploited on something we run", which is a different
// question with a different clock and, usually, a different person.
func urgentCmd(args []string) error {
	fs := flag.NewFlagSet("urgent", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to read")
	ledgerPath := fs.String("ledger", "", "acknowledgements JSON: who took each entry, and how it was closed")
	nowStr := fs.String("now", "", "evaluate the clocks at this RFC3339 time instead of now")
	format := fs.String("format", "text", "text or json")
	failOnBreach := fs.Bool("fail-on-breach", false, "exit non-zero when any entry passed its window unanswered")
	fast := fastLaneFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !(fast.EPSSThreshold >= 0 && fast.EPSSThreshold <= 1) || fast.InternetWindow <= 0 || fast.InternalWindow <= 0 || fast.MaxLaneSize <= 0 {
		return fmt.Errorf("fast lane requires an EPSS threshold in [0,1], positive windows and positive max-lane")
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}

	at := time.Now().UTC()
	if *nowStr != "" {
		t, err := time.Parse(time.RFC3339, *nowStr)
		if err != nil {
			return fmt.Errorf("--now: %w", err)
		}
		at = t
	}

	ledger := urgent.Ledger{}
	if *ledgerPath != "" {
		f, err := os.Open(*ledgerPath)
		if err != nil {
			return err
		}
		defer f.Close()
		if ledger, err = urgent.LoadLedger(f); err != nil {
			return fmt.Errorf("%s: %w", *ledgerPath, err)
		}
	}

	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}

	corr := correlate.Correlate(&b.Graph, b.Batches)
	ranking := prioritize.DefaultPolicy()
	ranking.FastLane = fast
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, ranking)
	lane := urgent.Select(scored, &b.Graph, ledger, *fast, at)

	switch *format {
	case "json":
		if err := writeJSON(lane); err != nil {
			return err
		}
	case "text":
		fmt.Println(lane.Summary())
		if len(lane.Entries) > 0 {
			fmt.Println()
			for _, e := range lane.Entries {
				fmt.Print(e.Describe(at))
				fmt.Println()
			}
			// The lane is only honest if an operator can see how the exploited
			// set was chosen, so say what is not in it and why.
			fmt.Printf("%d of %d findings are in the fast lane. The rest are in the ordinary queue:\n", len(lane.Entries), len(scored))
			fmt.Println("  run `krino triage` for those. Entering this lane takes reported exploitation,")
			fmt.Println("  or a high predicted probability on something reachable from outside.")
		}
		if breached := lane.Breached(); len(breached) > 0 {
			fmt.Printf("\n%d entr%s passed the window with nobody answering:\n", len(breached), pluralY(len(breached)))
			for _, e := range breached {
				owner := orDefault(e.Owner, "nobody named")
				fmt.Printf("  %s on %s — overdue since %s, owned by %s\n",
					e.Finding.RuleID, e.Finding.Asset, e.DueAt.UTC().Format(time.RFC3339), owner)
			}
			fmt.Println("A breach is not a state to sit in. Fix it, remove the exposure, or accept it")
			fmt.Println("in the ledger with a name and an expiry — those are the three ways out.")
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	if *failOnBreach {
		if breached := lane.Breached(); len(breached) > 0 {
			return fmt.Errorf("%d fast-lane entr%s past the window unanswered", len(breached), pluralY(len(breached)))
		}
	}
	return nil
}

func pluralY(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// reevalCmd re-matches stored inventories against the current advisory data.
//
// It is the counterpart to the nightly rescan, and the difference is what it
// does not do: no registry pull, no layer flattening, no package parsing. An
// image's inventory does not change between pushes; the advisory data changes
// constantly. So this holds the first constant and re-runs only what actually
// moved — which is cheap enough to run every hour, which is the only way a
// 20-hour exploit window is survivable.
func reevalCmd(args []string) error {
	fs := flag.NewFlagSet("reeval", flag.ContinueOnError)
	storeDir := fs.String("store", "", "directory of recorded inventories, written by krino scan --store")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	offline := fs.Bool("offline", false, "use only the archives already in --db; never reach the network for advisory data")
	maxAge := fs.Duration("max-db-age", time.Hour, "re-download an advisory archive older than this")
	kevSrc := fs.String("kev", threat.KEVURL, "CISA KEV catalogue: a URL or a local file, empty to skip")
	epssSrc := fs.String("epss", threat.EPSSURL, "EPSS scores: a URL or a local file, empty to skip")
	euvdSrc := fs.String("euvd", threat.EUVDURL, "the EU Vulnerability Database's exploited list: a URL or a file saved by Krino, empty to skip")
	format := fs.String("format", "text", "text or json")
	dryRun := fs.Bool("dry-run", false, "report what changed without updating the stored results")
	failOnUrgent := fs.Bool("fail-on-urgent", false, "exit non-zero when something became known-exploited or sharply more likely to be")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *storeDir == "" {
		return fmt.Errorf("--store is required: point it at the directory krino scan --store wrote to")
	}

	st, err := reeval.NewFileStore(*storeDir)
	if err != nil {
		return err
	}
	records, err := st.List()
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("%s holds no inventories: run krino scan --store %s IMAGE first", *storeDir, *storeDir)
	}

	ctx := context.Background()
	now := time.Now().UTC()

	// Every ecosystem the estate needs, fetched once and matched against every
	// inventory that speaks it.
	var ecos []match.Ecosystem
	seen := map[match.Ecosystem]bool{}
	for _, r := range records {
		for _, e := range match.EcosystemsFor(&r.Asset) {
			if !seen[e] {
				seen[e] = true
				ecos = append(ecos, e)
			}
		}
	}

	// The prior state is the estate's own, so "changed" means changed since
	// these results were produced rather than since some other clock.
	prior := reeval.Latest(records)
	var feeds []feed.State
	if !*offline && len(ecos) > 0 {
		if feeds, err = match.Fetch(ctx, *dbDir, ecos, *maxAge, prior); err != nil {
			return err
		}
	} else {
		feeds = prior
	}

	db, err := match.Load(*dbDir, ecos)
	if err != nil {
		return err
	}
	if db.Count == 0 {
		return fmt.Errorf("no advisory data for %v in %s: run without --offline, or point --db at a directory holding the archives", ecos, *dbDir)
	}
	// What the findings are matched against is the parsed advisory set, not
	// whichever archive happened to be downloaded.
	feeds = match.Reconcile(feeds, db, prior, now)

	intel := threat.LoadWith(ctx, threat.Options{KEV: *kevSrc, EPSS: *epssSrc, EUVD: *euvdSrc, Offline: *offline, Dir: *dbDir})
	fmt.Fprintf(os.Stderr, "%s\n", intel.Summary())
	feeds = append(feeds, intel.States(now)...)

	policy := prioritize.DefaultPolicy()
	rematch := func(a *asset.Asset) ([]finding.Finding, error) {
		g := asset.Graph{Assets: []asset.Asset{*a}}
		corr := correlate.Correlate(&g, nil)
		matched := db.Match(a)
		if err := db.Err(); err != nil {
			return nil, fmt.Errorf("advisory data: %w", err)
		}
		return prioritize.Apply(corr.Apply(intel.Apply(matched)), &g, policy), nil
	}

	res := reeval.Run(records, feeds, rematch, now)

	if !*dryRun {
		if err := reeval.Save(st, records); err != nil {
			return err
		}
	}

	switch *format {
	case "json":
		if err := writeJSON(res); err != nil {
			return err
		}
	case "text":
		// An asset ID is a digest; a person reading a change report wants the
		// reference they pushed.
		name := map[string]string{}
		for _, r := range records {
			name[r.Asset.ID] = orDefault(r.Asset.Source.Reference, r.Asset.ID)
		}
		label := func(id string) string { return orDefault(name[id], id) }

		fmt.Println(res.Summary())
		if len(res.Changes) > 0 {
			fmt.Println()
			for _, c := range res.Changes {
				mark := " "
				if c.Urgent() {
					mark = "!"
				}
				fmt.Printf("%s %-16s %-14s %s\n", mark, c.Kind, c.RuleID, label(c.Asset))
				fmt.Printf("    %s — %s\n", orDefault(c.Package, "no package"), c.Why)
				if c.Before != "" || c.After != "" {
					fmt.Printf("    %s → %s\n", orDefault(c.Before, "—"), orDefault(c.After, "—"))
				}
			}
		}
		for _, line := range res.Incomplete {
			fmt.Printf("\nincomplete: %s\n", line)
		}
		for id, msg := range res.Errors {
			fmt.Printf("\ncould not re-match %s: %s (its previous results are unchanged)\n", label(id), msg)
		}
		if *dryRun && len(res.Changes) > 0 {
			fmt.Println("\n--dry-run: the stored results still describe the previous advisory data.")
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	if *failOnUrgent {
		if urgent := res.Urgent(); len(urgent) > 0 {
			return fmt.Errorf("%d finding(s) became known-exploited or sharply more likely to be", len(urgent))
		}
	}
	return nil
}

// scan is the whole pipeline against a real image: pull it over the OCI
// distribution spec, read its package databases, match them against advisory
// data, then correlate, score and report. No daemon and no local container
// engine is involved — the image is read from the registry the same way a
// runtime would fetch it.
func scan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	platform := fs.String("platform", "linux/amd64", "platform to select from a multi-architecture image")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	offline := fs.Bool("offline", false, "use only the archives already in --db; never reach the network for advisory data")
	maxAge := fs.Duration("max-db-age", 24*time.Hour, "re-download an advisory archive older than this")
	format := fs.String("format", "text", "text, sarif or json")
	output := fs.String("output", "", "also write the full scan bundle here, for later triage, verify or explain")
	store := fs.String("store", "", "record this inventory here so krino reeval can re-match it when the advisory data moves")
	policyPath := fs.String("policy", "", "prioritization policy JSON (defaults built in)")
	failOn := fs.String("fail-on", "", "exit non-zero when any finding lands in this action bucket (act_now, schedule)")
	allowGaps := fs.Bool("allow-gaps", false, "let --fail-on pass even when part of the inventory could not be read (an rpm database, an unverified pull). Off by default: an image that was not fully scanned has not passed")
	username := fs.String("username", "", "registry username")
	password := fs.String("password", "", "registry password or token (prefer --password-stdin)")
	passwordStdin := fs.Bool("password-stdin", false, "read the registry password from stdin, so it never reaches the process list")
	token := fs.String("token", "", "registry bearer token, used instead of a password")
	authFile := fs.String("auth-file", "", "Docker config.json or Podman auth.json to read credentials from")
	pullSecret := fs.String("pull-secret", "", "Kubernetes image pull secret: a Secret in JSON or YAML, or a bare .dockerconfigjson")
	anonymous := fs.Bool("anonymous", false, "ignore all stored credentials and pull anonymously")
	caCert := fs.String("ca-cert", "", "PEM bundle for a registry with an internal certificate authority")
	skipTLS := fs.Bool("insecure-skip-tls-verify", false, "retired, configure a trusted registry CA instead")
	kevSrc := fs.String("kev", threat.KEVURL, "CISA KEV catalogue: a URL or a local file, empty to skip")
	epssSrc := fs.String("epss", threat.EPSSURL, "EPSS scores: a URL or a local file, empty to skip")
	euvdSrc := fs.String("euvd", threat.EUVDURL, "the EU Vulnerability Database's exploited list: a URL or a file saved by Krino, empty to skip")
	checkProvenance := fs.Bool("provenance", true, "look for signatures, provenance attestations and SBOMs in the registry (skipped with --offline)")
	redhatUnfixed := fs.Bool("redhat-unfixed", true, "for RHEL, UBI, CentOS, Rocky and Alma images, also report what Red Hat has not fixed, deferred or will not fix (its VEX data; the first run downloads several hundred megabytes once)")
	signedBy := fs.String("signed-by", "", "expected keyless signer identity (regular expression), to verify the signature with cosign")
	signedByIssuer := fs.String("signed-by-issuer", "", "OIDC issuer of the expected signer, e.g. https://token.actions.githubusercontent.com")
	signingKey := fs.String("signing-key", "", "public key the image should be signed with, to verify with cosign")
	cveRecords := fs.Bool("cve-records", true, "read each CVE's record for CISA's SSVC assessment, weakness type and attack vector (cached in --db; with --offline, cache only)")
	// The image reference is accepted before or after the flags: Go's flag
	// package stops at the first non-flag argument, and "scan IMAGE --output x"
	// is how everyone actually types it.
	ref, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if ref == "" || fs.NArg() > 0 {
		return fmt.Errorf("usage: krino scan IMAGE [flags]")
	}
	ctx := context.Background()

	auth := registry.Auth{
		Username:   *username,
		Password:   *password,
		Token:      *token,
		AuthFile:   *authFile,
		PullSecret: *pullSecret,
		Anonymous:  *anonymous,
	}
	if *passwordStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
		if len(raw) > 65536 {
			return fmt.Errorf("registry password input exceeds 64 KiB")
		}
		if err != nil {
			return fmt.Errorf("reading password from stdin: %w", err)
		}
		auth.Password = strings.TrimRight(string(raw), "\r\n")
	}
	// Registries added with krino integrate add registry (and the registries
	// of cloud integrations) are tried after explicit credentials. A missing
	// integrations file is the normal case and means none.
	if all, err := integrationStore("").List(); err == nil && len(all) > 0 {
		auth.Integrations = integrate.Keychain(ctx, all)
	}
	if *skipTLS {
		return errors.New("certificate verification is required, supply the registry CA")
	}
	// An image saved to a file needs no registry credentials, and its path
	// is not a registry name to check them against.
	var keychain authn.Keychain
	if _, local := collect.ArchivePath(ref); !local {
		kc, order, err := auth.KeychainFor(ref, false)
		if err != nil {
			return err
		}
		keychain = kc
		fmt.Fprintf(os.Stderr, "credentials, in order: %s\n", strings.Join(order, ", "))
	}
	started := time.Now()
	a, err := collect.Image(ctx, ref, collect.Options{
		Platform:      *platform,
		Keychain:      keychain,
		CACert:        *caCert,
		SkipTLSVerify: *skipTLS,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pulled %s (%s) in %s: %d package(s)\n",
		ref, a.Source.Digest, time.Since(started).Round(time.Millisecond), len(a.Packages))
	for _, gap := range a.Gaps {
		fmt.Fprintf(os.Stderr, "  gap: %s\n", gap)
	}

	// When there is a store, the feed state it already holds is the baseline:
	// it is what makes this scan's snapshots comparable with the ones a later
	// krino reeval will see, rather than every scan looking like a first sync.
	var prior []feed.State
	var recorder *reeval.FileStore
	if *store != "" {
		if recorder, err = reeval.NewFileStore(*store); err != nil {
			return err
		}
		existing, err := recorder.List()
		if err != nil {
			return err
		}
		prior = reeval.Latest(existing)
	}

	policy := prioritize.DefaultPolicy()
	if *policyPath != "" {
		raw, err := os.ReadFile(*policyPath)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &policy); err != nil {
			return fmt.Errorf("decode policy: %w", err)
		}
	}

	// Exploitation data ranks what was found; it never finds anything.
	intel := threat.LoadWith(ctx, threat.Options{KEV: *kevSrc, EPSS: *epssSrc, EUVD: *euvdSrc, Offline: *offline, Dir: *dbDir})
	fmt.Fprintf(os.Stderr, "%s\n\n", intel.Summary())

	an := &analyser{
		dbDir: *dbDir, offline: *offline, maxAge: *maxAge, prior: prior, intel: intel,
		cveRecords: *cveRecords, provenance: *checkProvenance, keychain: keychain, log: os.Stderr, redhatVEX: *redhatUnfixed,
		policy: provenance.Policy{Identity: *signedBy, Issuer: *signedByIssuer, Key: *signingKey},
	}
	matched, err := an.analyse(ctx, ref, a)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr)
	// Record the exploitation data used, next to the advisory data, so the
	// bundle's freshness covers everything this result depended on — and a
	// KEV catalogue that failed to load is visible as failed, not absent.
	feeds := an.states()
	graph := asset.Graph{Assets: []asset.Asset{*a}}

	// No agent has reported on a freshly pulled image, so every finding is
	// unobserved — which the report says plainly rather than treating as safe.
	corr := correlate.Correlate(&graph, nil)
	scored := prioritize.Apply(corr.Apply(matched), &graph, policy)

	// Record the inventory for re-evaluation. This is the cheap half of the
	// scan — the package list — and it is the half that does not change until
	// somebody pushes a new image. Keeping it means the next advisory update
	// costs a re-match rather than another pull.
	if recorder != nil {
		if err := recorder.Put(&reeval.Record{
			Asset: *a, Findings: scored,
			Feeds:     feeds,
			MatchedAt: time.Now().UTC(), StoredAt: a.CollectedAt,
		}); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "inventory recorded in %s for re-evaluation\n\n", *store)
	}

	b := &bundle.Bundle{Graph: graph, Findings: scored, Feeds: feeds}
	if *output != "" {
		if err := fileguard.Replace(*output, b.Write); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "bundle written to %s\n\n", *output)
	}

	estate := report.Survey(&graph)
	switch *format {
	case "text":
		if err := report.WriteText(os.Stdout, report.Input{
			Findings: scored, Coverage: corr.Coverage, Estate: &estate,
		}); err != nil {
			return err
		}
	case "sarif":
		if err := writeJSON(report.BuildSARIF(scored, version)); err != nil {
			return err
		}
	case "json":
		if err := writeJSON(map[string]any{
			"estate":   estate,
			"summary":  report.Summarize(scored),
			"findings": scored,
		}); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	if *failOn != "" && !*allowGaps {
		if err := gapGate(graph.Assets); err != nil {
			return err
		}
	}
	if *failOn != "" {
		s := report.Summarize(scored)
		switch *failOn {
		case "act_now":
			if s.Act > 0 {
				return fmt.Errorf("%d finding(s) require action", s.Act)
			}
		case "schedule":
			if s.Act+s.Schedule > 0 {
				return fmt.Errorf("%d finding(s) at or above schedule", s.Act+s.Schedule)
			}
		default:
			return fmt.Errorf("unknown --fail-on value %q", *failOn)
		}
	}
	return nil
}

// gapGate fails a CI gate when any asset's inventory is incomplete.
//
// Without it, an image whose package database could not be read reports no
// findings, and "no findings" passes every threshold — so the image Krino
// could not scan is the one most likely to sail through. A gate is a claim
// that something was checked; a gap means it was not.
func gapGate(assets []asset.Asset) error {
	var lines []string
	for _, a := range assets {
		for _, g := range a.Gaps {
			lines = append(lines, fmt.Sprintf("  %s: %s", a.ID, g))
		}
		if a.Partial && len(a.Gaps) == 0 {
			lines = append(lines, fmt.Sprintf("  %s: inventory is marked partial", a.ID))
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return fmt.Errorf("not passing the gate: part of the inventory could not be read, so a clean result here would be unverified\n%s\n"+
		"pass --allow-gaps to accept this deliberately", strings.Join(lines, "\n"))
}

// splitPositional pulls the first bare argument out of a flag list.
func orDefault(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func splitPositional(args []string) (string, []string) {
	var positional string
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if positional == "" && !strings.HasPrefix(a, "-") {
			positional = a
			continue
		}
		rest = append(rest, a)
	}
	return positional, rest
}

// defaultDBDir keeps advisory archives in the user cache, so repeated scans on
// a laptop or a CI runner with a warm cache do not re-download them.
func defaultDBDir() string {
	// Set by the console for the scan a fix runs to prove itself, so that
	// scan reads the same advisory data as the one that found the problem.
	if dir := os.Getenv("KRINO_DB"); dir != "" {
		return dir
	}
	if dir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(dir, "krino", "db")
	}
	return filepath.Join(".krino", "db")
}

// verifyFix builds the fixed image and runs it, which is the difference between
// telling someone a version number and giving them something they can merge.
// Podman only: no daemon, no socket, rootless, and identical on a laptop and in
// an unprivileged CI pod.
func verifyFix(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to read")
	target := fs.String("finding", "", "finding id, key or CVE to test the fix for")
	smoke := fs.String("smoke-test", "", "command to run inside the candidate, e.g. \"/usr/local/bin/selftest\"")
	network := fs.Bool("network", false, "give the candidate a network namespace (off by default)")
	allowRootful := fs.Bool("allow-rootful-podman", false, "build under rootful podman. Off by default: the build runs the image under test, and with rootful podman its root is root on this machine — an administrator's decision, not a default")
	dryRun := fs.Bool("dry-run", false, "print the Containerfile and the podman commands without running anything")
	grace := fs.Duration("startup-grace", 15*time.Second, "how long the entrypoint must stay up to count as started")
	workDir := fs.String("work-dir", "", "where to write the Containerfile (default: ./.krino/fix-<finding>)")
	srcFile := fs.String("containerfile", "", "the application's own Containerfile, required to test a base image swap")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || *target == "" {
		return fmt.Errorf("--bundle and --finding are required")
	}

	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	corr := correlate.Correlate(&b.Graph, b.Batches)
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, prioritize.DefaultPolicy())

	f, ok := findTarget(scored, *target)
	if !ok {
		return fmt.Errorf("no finding matching %q in this bundle", *target)
	}
	cand, ok := b.Candidates[f.Key()]
	if !ok {
		return fmt.Errorf("%s has no candidate fix recorded, so there is nothing to build", f.RuleID)
	}
	a := b.Graph.ByID()[f.Asset]
	var source string
	if *srcFile != "" {
		raw, err := os.ReadFile(*srcFile)
		if err != nil {
			return err
		}
		source = string(raw)
	}
	spec, err := specFor(f, a, cand, &b.Graph, corr, source)
	if err != nil {
		return err
	}
	spec.Network = *network
	spec.AllowRootful = *allowRootful
	spec.StartupGrace = *grace
	if *smoke != "" {
		spec.SmokeTest = strings.Fields(*smoke)
	}
	if err := spec.Normalize(); err != nil {
		return err
	}

	dir := *workDir
	if dir == "" {
		dir = filepath.Join(".krino", "fix-"+sanitize(f.RuleID))
	}

	if *dryRun {
		fmt.Printf("# %s\n\n%s\n", filepath.Join(dir, "Containerfile"), spec.Containerfile())
		fmt.Printf("podman build --pull=newer --file %s --tag %s %s\n", filepath.Join(dir, "Containerfile"), spec.Tag(), dir)
		fmt.Printf("podman run --detach --name krino-fixtest %s %s\n",
			"--cap-drop=ALL --security-opt=no-new-privileges --read-only --network=none", spec.Tag())
		return nil
	}

	res, err := verify.Run(context.Background(), spec, verify.Podman{}, dir)
	if err != nil {
		return err
	}
	// The result is kept beside the Containerfile it judged, so krino plan
	// can say which fixes have been tested and how they did.
	res.EvidenceID = plan.EvidenceID(f, cand)
	if err := verify.SaveSummary(dir, res); err != nil {
		return fmt.Errorf("save verification summary: %w", err)
	}
	if err := verify.WriteText(os.Stdout, res); err != nil {
		return err
	}
	return verificationExit(res.Verdict)
}

func verificationExit(verdict verify.Verdict) error {
	switch verdict {
	case verify.VerdictPass, verify.VerdictPassWithWarnings:
		return nil
	case verify.VerdictIncompatible, verify.VerdictFailed:
		return fmt.Errorf("the candidate did not work")
	default:
		return fmt.Errorf("verification did not complete")
	}
}

// specFor turns a finding and its candidate into a buildable plan. The runtime
// baseline comes along: the candidate is compared against how the workload
// actually behaves, not against an assumption about how it should.
func specFor(f finding.Finding, a *asset.Asset, c remediate.Candidate, g *asset.Graph, corr *correlate.Result, source string) (verify.Spec, error) {
	if a == nil {
		return verify.Spec{}, fmt.Errorf("finding %s has no asset in this bundle", f.RuleID)
	}
	if a.Platform.IsWindows() {
		return verify.Spec{}, fmt.Errorf("%s is a Windows asset: servicing updates are applied to a base image or a guest, not built in a container", a.ID)
	}
	base := a.Source.Digest
	if base == "" {
		base = a.Source.Reference
	}
	if base == "" {
		return verify.Spec{}, fmt.Errorf("%s records no image reference to build from", a.ID)
	}
	if !strings.Contains(base, "/") && a.Source.Reference != "" {
		base = a.Source.Reference
	}

	spec := verify.Spec{FindingID: f.RuleID, BaseImage: base, User: a.User, SourceContainerfile: source}
	switch {
	// A base image swap is only tested as such when the application's own
	// Containerfile is available to rebuild from. Otherwise the honest test is
	// the package upgrade applied to the image that exists: same package, same
	// version, same application, without pretending to rebuild something we
	// cannot see.
	case c.BaseImage != "" && source != "":
		spec.Changes = append(spec.Changes, verify.Change{Kind: verify.ChangeBaseImage, NewBaseImage: c.BaseImage})
	case f.Package != nil && c.Version != "":
		m, err := managerFor(f.Package.Type)
		if err != nil {
			return verify.Spec{}, err
		}
		spec.Changes = append(spec.Changes, verify.Change{
			Kind: verify.ChangePackage, Manager: m,
			Package: f.Package.Name, From: f.Package.Version, To: c.Version,
		})
	case c.BaseImage != "":
		return verify.Spec{}, fmt.Errorf("%s is fixed by rebuilding on %s: pass --containerfile so the application is rebuilt on the new base, "+
			"or record a fixed package version to test in place", f.RuleID, c.BaseImage)
	default:
		return verify.Spec{}, fmt.Errorf("%s has no fixed version or base image to build", f.RuleID)
	}

	// The baseline is what the agent saw on the asset being replaced.
	if b := baselineFor(f.Asset, g, corr); b != nil {
		spec.Baseline = b
	}
	return spec, nil
}

// baselineFor collects the recorded behaviour of an asset and everything
// running from it, which is what the candidate gets compared against.
func baselineFor(assetID string, g *asset.Graph, corr *correlate.Result) *verify.Baseline {
	ids := []string{assetID}
	for _, d := range g.Descendants(assetID) {
		ids = append(ids, d.ID)
	}
	var out verify.Baseline
	var found bool
	for _, id := range ids {
		cov, ok := corr.Coverage[id]
		if !ok || !cov.Observed {
			continue
		}
		found = true
		if h := cov.Duration().Hours(); h > out.WindowHours {
			out.WindowHours = h
		}
		a := g.ByID()[id]
		if a == nil {
			continue
		}
		for _, p := range a.Packages {
			for _, ev := range corr.Evidence[id+"|"+p.ID] {
				switch ev.Kind {
				case finding.EvidenceExecuted:
					out.Executables = appendUnique(out.Executables, ev.Path)
				case finding.EvidenceLoaded, finding.EvidenceOpened:
					out.Libraries = appendUnique(out.Libraries, ev.Path)
				case finding.EvidenceListening:
					if ev.Port != 0 && !containsInt(out.ListenPorts, ev.Port) {
						out.ListenPorts = append(out.ListenPorts, ev.Port)
					}
				}
			}
		}
	}
	if !found {
		return nil
	}
	return &out
}

func managerFor(pkgType string) (verify.Manager, error) {
	switch pkgType {
	case "rpm":
		return verify.ManagerDNF, nil
	case "deb":
		return verify.ManagerAPT, nil
	case "apk":
		return verify.ManagerAPK, nil
	case "python", "pypi":
		return verify.ManagerPip, nil
	case "npm":
		return verify.ManagerNPM, nil
	case "gem":
		return verify.ManagerGem, nil
	}
	return "", fmt.Errorf("no package manager can apply a %q upgrade inside an image: this fix needs a rebuild of the application instead", pkgType)
}

func findTarget(fs []finding.Finding, target string) (finding.Finding, bool) {
	for _, f := range fs {
		if f.ID == target || f.Key() == target || strings.EqualFold(f.RuleID, target) {
			return f, true
		}
	}
	return finding.Finding{}, false
}

func appendUnique(in []string, s string) []string {
	if s == "" {
		return in
	}
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}

func containsInt(in []int, n int) bool {
	for _, x := range in {
		if x == n {
			return true
		}
	}
	return false
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			b.WriteRune(r)
			continue
		}
		b.WriteRune('-')
	}
	return strings.Trim(b.String(), "-")
}

// feeds reports how current the vulnerability data is. Staleness is a silent
// failure otherwise: the scan runs, the report looks normal, and the advisory
// that would have mattered simply is not in the database.
// buildPlans turns each finding's candidate fix into remediation options,
// reusing the runtime evidence that already drove its ranking: whether the code
// loads at all, and for how long it was watched, are exactly the facts that
// decide whether an upgrade is mechanical, reviewable or a gamble.
func buildPlans(b *bundle.Bundle, scored []finding.Finding, corr *correlate.Result) map[string][]remediate.Option {
	if len(b.Candidates) == 0 {
		return nil
	}
	idx := b.Graph.ByID()
	plans := map[string][]remediate.Option{}
	for _, f := range scored {
		c, ok := b.Candidates[f.Key()]
		if !ok {
			continue
		}
		cov := corr.Coverage[f.Asset]
		usage := remediate.Usage{
			Observed:    cov.Observed,
			Loaded:      f.Reachability != finding.ReachabilityUnobserved && f.Reachability != finding.ReachabilityInstalled,
			WindowHours: cov.Duration().Hours(),
		}
		plans[f.Key()] = remediate.Plan(f, idx[f.Asset], c, usage)
	}
	return plans
}

// feeds checks ranking feeds separately from historical scan coverage.
func feeds(args []string) error {
	fs := flag.NewFlagSet("feeds", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle whose feed state to read")
	due := fs.Bool("due", false, "list the sources that should be updated now instead")
	kev := fs.String("kev", "", "check an offline KEV file or official HTTPS feed (official)")
	epss := fs.String("epss", "", "check an offline EPSS file or official HTTPS feed (official)")
	kp := fs.String("kev-sha256", "", "trusted lowercase SHA-256 of KEV source bytes")
	ep := fs.String("epss-sha256", "", "trusted lowercase SHA-256 of EPSS source bytes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected feed arguments")
	}
	if *kev != "" || *epss != "" || *kp != "" || *ep != "" {
		if *path != "" || *due || (*kp != "" && *kev == "") || (*ep != "" && *epss == "") {
			return errors.New("select ranking feeds separately from --bundle and --due, with a source for each pin")
		}
		for src, url := range map[*string]string{kev: threat.KEVURL, epss: threat.EPSSURL} {
			if *src == "official" {
				*src = url
			} else if strings.Contains(*src, "://") {
				return errors.New("use official or a local file")
			}
		}
		intel := threat.LoadPinned(context.Background(), *kev, *epss, *kp, *ep, false)
		now := time.Now().UTC()
		states := intel.States(now)
		fmt.Println("Ranking inputs only · no vulnerability detection coverage")
		fmt.Println(intel.Summary())
		rep := feed.Assess(feed.Recorded(feed.DefaultSources(), states), states, now)
		for _, a := range rep.Assessments {
			fmt.Printf("%s · %s · %s · age limit %s\n", a.Source.ID, a.Status, intel.SourceSummary(a.Source.ID), a.Source.MaxStaleness)
		}
		if len(rep.Blocking()) != 0 || len(intel.Missing) > 0 {
			return errors.New("ranking feed check incomplete")
		}
		return nil
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required: freshness is read from the data a scan recorded")
	}
	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	states := b.Feeds
	if len(states) == 0 {
		return fmt.Errorf("%s records no vulnerability-data state, so its freshness cannot be judged (an --offline scan records none)", *path)
	}
	sources := feed.Recorded(feed.DefaultSources(), states)
	now := time.Now()

	if *due {
		for _, s := range feed.Due(sources, states, now) {
			fmt.Printf("%-18s %-12s every %-6s %s\n", s.ID, s.Kind, s.Cadence, s.Notes)
		}
		return nil
	}

	rep := feed.Assess(sources, states, now)
	fmt.Println(rep.Summary())
	fmt.Println()
	for _, a := range rep.Assessments {
		mark := " "
		if a.Blocking() {
			mark = "!"
		}
		fmt.Printf("%s %-18s %-12s %s\n", mark, a.Source.ID, a.Status, a.Message)
	}
	return nil
}

func validate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to validate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}
	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	events := 0
	for _, batch := range b.Batches {
		events += len(batch.Events)
	}
	fmt.Printf("ok: %d asset(s), %d batch(es), %d event(s), %d finding(s)\n",
		len(b.Graph.Assets), len(b.Batches), events, len(b.Findings))
	return nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
