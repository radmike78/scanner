# Krino

Krino finds what is wrong in your container images, tells you in plain
language which of it matters, and helps you fix it. It needs no root, and
it publishes and deploys nothing.

```sh
make build
bin/krino ui          # in your browser: scan, read the report, fix
```

| You want to | Do this |
|---|---|
| Scan and fix from a browser | `bin/krino ui`. See [Krino in your browser](docs/browser.md) |
| Scan one image from a terminal | `bin/krino assess IMAGE`. See [Assess](docs/assess.md) |
| Fix what it found | `bin/krino fix IMAGE`. See [Fix options and Ansible playbooks](docs/fix-options.md) |
| Do from a terminal what the browser does, or the other way round | [The console and the command line](docs/console-and-command-line.md) |
| Hand something to an auditor | [Papers for auditors and regulators](docs/auditor-reports.md) |
| Give a customer a list of what is in an image | [A software bill of materials](docs/bill-of-materials.md) |
| Know how accurate it is | [The benchmark](docs/benchmark.md) |
| See the commands | `bin/krino help` |

## Start here: scan and get an explanation

One command scans an image, a registry or a running cluster and explains what
it found in plain language: what each vulnerability is, whether anyone is
exploiting it, whether it can be exploited where it runs, what happens if it
is, and whether it needs fixing at all.

```sh
make build
bin/krino assess registry.access.redhat.com/ubi9/ubi:9.4
bin/krino assess --registry NAME      # the images in a registry
bin/krino assess --cluster NAME       # everything running in a cluster
```

It prints a short summary and writes the full report to `krino-report.html`.
Every vulnerability lands in one of five decisions: fix now, fix soon, fix in
a routine update, watch, or no action needed here. Nothing runs as root. See
[Assess](docs/assess.md).

Java libraries are found inside application archives, and images that run
AI models get their own section, including whether each model file can run
code when it is loaded. See
[Java libraries and AI workloads](docs/java-and-ai.md).

Every image is also checked for credentials somebody left in it, including
in files a later build step deleted, and for signs that something was put
there to do harm, such as a cryptocurrency miner. See
[Credentials and signs of harm](docs/credentials-and-harm.md).

An image that sets up MCP servers for an AI model has them reviewed: which
can run commands, which are downloaded at start without a fixed version,
and which hold a key in their settings. A model file Krino could not read is
never counted as a pass.

Each AI workload also gets a security review: guardrails, model signatures,
what a model could do through it, the access it holds, and how it is
contained. The review follows the Open Secure AI Alliance's control layers
and the Coalition for Secure AI's guidance, and says plainly what a scan
cannot see. See [AI security and guardrails](docs/ai-security.md).

Each fix lists the ways to do it, smallest change first, and
`--ansible DIR` writes Ansible playbooks for the ones Krino can automate:
update only the affected packages, prove it by scanning the result, and
publish nothing unless told to. They run as your normal user, and escalate
with `become` only for the steps that need it, and only if you turn it on. See
[Fix options and Ansible playbooks](docs/fix-options.md). `krino fix IMAGE
--step N` runs one for you, as the console's Fix this now does.

For a vulnerable library, `krino fix-libraries` changes the version number
where the application is built from, in `requirements.txt`,
`pyproject.toml`, `package.json`, `pom.xml`, `build.gradle` or `go.mod`, and can propose the change as a pull request, from the
command line or from the console. It does not merge, and does not move a
library to a new major version unless asked.

How accurate is it? Krino, Trivy and Grype were given the same 22 images,
built on Debian, Alpine, Ubuntu, Red Hat, SUSE, Oracle, AlmaLinux and
Amazon Linux, and checked against what each image's own vendor says.
On the 19 images a vendor's answer could judge, Krino found everything
the vendors list and reported nothing the vendors say is not there.
Every place it disagreed with a vendor in earlier runs was looked into,
and several were faults in Krino that are now fixed. The numbers, the method, and what they do not show are in
[the benchmark](docs/benchmark.md), and anyone can run it again.

`krino bom` writes what a scan found installed as a software bill of
materials, in CycloneDX or SPDX. See
[A software bill of materials](docs/bill-of-materials.md).

`krino evidence` writes, from a scan, the papers an auditor or a regulator
asks for: a vulnerability report in FedRAMP's published format, draft
notices for the EU Cyber Resilience Act, and a summary for a PCI DSS
assessor. They are drafts: Krino fills in what a scan can know, leaves
empty what only you can decide, and sends nothing. See
[Papers for auditors and regulators](docs/auditor-reports.md).

No AI model is built in, and Krino's explanations are written without one. If
your organisation has a model, a service you pay for or one you run
privately, connect it and the report gains a box for asking it questions
about what you are reading. The model can read the report; it cannot change
it. See [Connecting your own AI model](docs/ai-model.md).

## The evaluation console

The repository also holds a second, larger console, started with
`./quickstart.sh`. It is built for reviewing evidence under separate
approvals, and it is separate from `krino ui`. Most people want `krino ui`.
[How the two relate](docs/browser.md#how-this-relates-to-the-evaluation-console).

[Choose a demo or engineering evaluation](docs/evaluation-readiness.md) · Run `./quickstart.sh doctor` on Linux before starting.

[Run a controlled application trial](docs/application-trials.md) · Optional offline worker and separate reviewer login.

[Prepare an offline console](docs/offline-console.md) · [Build and compare a held application](docs/project-build.md)

[Evaluation changes and operator guides](docs/evaluation-notes.md) · [Verify the package and test your installation](docs/evaluation-distribution.md)

[Review a dependency change](docs/project-review.md) · [Feature status and limitations](docs/feature-completion.md) · [Signed assessment reports](docs/signed-assessments.md)

Krino brings workload findings together, explains what to fix first and
shows the evidence behind each recommendation. Development focuses on
Kubernetes, OCI containers and AI workloads. See the [current scope and
open release gates](docs/release-readiness.md#kubernetes-product-sequence)
and [saved scanner selection](docs/unified-reporting.md#select-expected-scanners).
[Scan approved images](docs/approved-images.md) from the local analyst console. Choose local archives or separately authorized, digest-pinned OCI transfers from a lab registry. Queue a batch now or later, then run selected engines together, sequentially or with adaptive scheduling. Saved report import remains available without the optional worker. The [transfer policy](docs/approved-images.md#larger-images-and-blob-storage) covers bounded Docker schema 2 and OCI transfers, optional index pinning and private blob storage. Check [qualification limits](docs/release-readiness.md#transfer-and-intelligence-qualification) before evaluating a registry.
Live four-engine scanning of arbitrary selected images remains open.

[Browse registry inventory and save scanner profiles](docs/registry-profiles.md)
under **Integrations**. Registry connections read metadata. Profiles control
which saved reports are expected and how workers process them.
Open a repository and choose **Inspect** beside a tag to
[follow a saved assessment to its remediation task](docs/registry-profiles.md#follow-a-finding).
You can review coverage and disagreements before recording a decision.
Review [plain-language consequences and approved intelligence](docs/intelligence-explanations.md) without an AI service. [Compare Debian and upstream package advisories and replay signed fleet evidence](docs/intelligence-explanations.md#compare-advisory-versions-and-watch-renewals) with PostgreSQL schema 9.

## Try Krino locally

On a Linux workstation with **rootless Podman**, run the following in a
private terminal as your regular user.

```sh
git clone https://github.com/radmike78/scanner.git
cd scanner
./quickstart.sh
```

Open **[http://localhost:8080](http://localhost:8080)** and paste the local
access key printed by the launcher. Choose **Start assessment** for the guided workflow or **View results**
to explore the synthetic portfolio. **Settings → My assessments** opens your local
history. On smaller screens, open **Menu** to find it.

First startup downloads pinned build and PostgreSQL images, builds Krino,
migrates a private database and starts the local assessment worker. No external
database, cluster, certificate enrollment or enterprise login is needed.

![Krino comprehensive assessment and four focused choices](docs/images/evaluation-home.png)

[Tablet](docs/images/evaluation-home-820.png) · [Mobile](docs/images/evaluation-home-390.png) · [Dark theme](docs/images/evaluation-dark.png)

### Review a container image change

Open **Remediation → Remediate a container image** for a digest and options.
The [disposable image lab](docs/image-qualification.md) rebuilds three pinned
Linux examples with rootless Podman. Compare SBOMs, test the application
and inspect a quarantined candidate with `krino image-review`. Independent
security evidence and human approval remain required.

### Check a Linux remediation trial

[Run a disposable APT trial or inspect independent evidence](docs/guest-qualification.md).
The offline assurance dashboard separates installation, vulnerability status,
application health and recovery. Linux lab operators can use
`krino qualify-guest --evidence DIR --profile FILE --format dashboard`
to generate a private report. The quickstart does not provision signing
keys or deploy patches.

### What you can explore

- [Combine separate scanner reports](docs/unified-reporting.md#combine-separate-reports-for-one-image)
  for one manifest with a matching SBOM, OpenVEX and OpenSCAP evidence.
  Imported files remain unverified. No live image scan runs.
- Follow a risk from the executive overview to a component, its exposure,
  business impact and individual scanner observations. Compare four-source
  agreement, conflicting proposals and missing coverage.
- Explore 33 synthetic workloads across eleven applications, including
  Kubernetes, OpenShift, Linux, Windows, virtualization and GPU inventory.
- Review cross-application changes. Rehearse approval, verification and
  rollback in memory. Reloading clears the rehearsal.
- Inspect control evidence and a draft OSCAL POA&M. Download HTML, Excel,
  CSV, JSON or SARIF and use **Print or save as PDF** for a PDF.

![Risk explanation and expanded observation in the local evaluation](docs/images/evaluation-evidence.png)

### Understand a result

Start with coverage and the most urgent changes. Expand a corrective action
for affected workloads, consequences and verification steps. Select a finding
category to inspect the underlying evidence. Use **Remediation** to focus
on changes shared across applications, and **Reports** to export.

Choose **Vulnerabilities** and open a finding. Switch between **Executive**,
**Administrator** and **Security engineer** to inspect applicability, recovery
and the observations supporting the assessment. **Remediation** groups
proposals into campaigns by dependency wave. Open a campaign for owners,
deadlines, security priority, operational risk and missing evidence.

For saved assessments, open **My assessments → Remediation**. Search by
owner, application or advisory. Choose **Review task** to assign a deadline,
request an exception or inspect the decision history. Sign in with the
separate reviewer key to review a request. Use **Refresh tasks** after
another reviewer makes a decision.

Each assessment keeps its own decisions. **Reported after closure** links
a new explicit affected observation to the earlier human closure when
the workload, package and stream, versions, action, origin and engine set
match and the new coverage is complete and undisputed. Confirm the evidence
before acting. Missing observations never close a task. The view is limited
to 4,096 tasks. For larger histories open the individual assessments.

**Automation** lists availability. The [optional lab preflight](deploy/automation/README.md)
runs separately and can only simulate a Debian package transaction.
The [disposable certifi lab](deploy/automation/lab/README.md) performs a
real package upgrade, checks two specific trust-root withdrawals, exercises
a controlled failure and restores its own temporary copy. It requires
explicit lab authorization and never targets a customer host.
The [package and evidence trials](deploy/automation/package-trials.md)
cover disposable data-package updates and separate checks of signed image
assessments. Both are operator tools outside the browser. Neither runs a
live scan or deploys a change to a customer workload.

![Executive summary with incomplete coverage and priority actions](docs/images/evaluation-summary.png)

### Assess configuration and best practices

Choose **Best practices** below the task cards. Filter the synthetic
portfolio by category, workload, severity or owner. Open a result to see
the observed value, source, risk, corrective action and verification steps.
Try the vSphere profile to see HA capacity and VMware Tools decisions.
**Rule coverage** separates decisions from evidence gaps and flags old rules.
Use an individual result to draft a rule or request a time-limited exception.
Approval requires a separately trusted signer outside the browser.

For an assessment with no scanner results, open **Settings → My assessments → Import
evidence → Configuration and best practices**. Select
[`testdata/practices.json`](testdata/practices.json) and choose all
applicable practices or **Backup and recovery**. The sample spans four
workloads and groups two under one recovery exercise. See the
[rule catalog, evidence format and approval instructions](docs/practice-assessment.md).

![A PostgreSQL lifecycle finding with the scope and evidence visible](docs/images/evaluation-practices.png)

### Run an assessment without a file

Choose **Start assessment → Krino evaluation worker** and keep the
comprehensive scope. Under **Advanced settings**, choose three or eight
samples. Review the target, then press **Start assessment**. You can cancel
during collection. Choose **Review results → Inspect workload and
control checks** to review process identity, privilege settings, seccomp
and sampled Go memory use. **System health** shows the worker heartbeat,
budget, database connection and queue activity.

Choose **Kubernetes** or **Red Hat OpenShift** for a review of
workload settings you enter. No cluster credentials are needed. The worker
only measures itself. Settings checks use your answers. Both remain **partial**
because vulnerability scanning is unavailable in this profile. Live concurrent
Trivy, Clair, Grype and Krino CVE assessment remains an external acceptance item.

[Review an assessment before starting it](docs/images/evaluation-wizard.png)

![Guided worker assessment with partial coverage and a link to review results](docs/images/evaluation-native.png)

### Inventory a small OCI archive

Choose **Start assessment → Containers and registries → Comprehensive →
Inventory a small OCI archive**. Select a sanitized, authorized single-image
Linux OCI tar, choose the exact platform and enter the independently trusted
platform manifest SHA-256. The local service receives the archive and
checks its bytes without running the image. Review package versions, gaps
and default-user posture. Download JSON for the inventory. The archive
and expanded layers are each limited to 4 MiB in this profile. All four
vulnerability engines remain unavailable for this selection. See
[archive requirements and CLI limits](docs/s0-acceptance.md#inventory-a-small-archive).

On Linux, inventory an authorized OCI layout directory directly with the
[CLI](docs/s0-acceptance.md#inventory-a-linux-oci-directory). Use the
publisher's platform manifest digest and exact platform. The CLI also
supports [private retention and recovery of signed image evidence](docs/s0-acceptance.md#retain-and-recheck-original-evidence).

### Check a local OCI image

Choose **Start assessment → Containers and registries → Comprehensive →
Check a local OCI image**. Select the metadata and blobs of an authorized Linux OCI layout
and supply its trusted platform manifest digest. The browser checks the
image blobs locally. The worker assesses the default user. All four CVE
engines remain unavailable on this path. See [input limits and the private
benchmark procedure](docs/s0-acceptance.md).

### Run Trivy, Grype and Clair together

On Linux amd64 with rootless Podman, run this from your checkout.

```sh
./quickstart.sh compare --output "$HOME/krino-lab.json"
```

The three engines run concurrently alongside Krino on **two fixed synthetic
images**. Review the per-engine status, observation count and measured overlap
in your terminal. Open **Settings → Integrations → Compare Trivy, Grype and Clair →
Import comparison snapshot** to view the saved report. Choose a fresh filename
each time. [Requirements and limitations](docs/clair-evaluation.md#parallel-image-comparison)
include a shared fictional advisory and no user-selected images or live CVE feeds.

### Run Clair or check an existing service

On Linux, run `./quickstart.sh clair start` after startup to run an isolated
Clair service and dedicated PostgreSQL. Open **Settings → Integrations → Clair and
Red Hat Quay** to review service checks. [Connect multiple existing Clair or
Quay instances](docs/clair-evaluation.md) with an operator-managed file.
These checks verify services only. Live image scanning remains unavailable.

### Evaluate your own files

Open **Settings → My assessments → Import evidence** and choose the evidence type. Select a sanitized
test file, confirm authorization and click **Start assessment**. The local
worker checks the input and prepares a report. Partial coverage stays
visible. Reopen stored jobs, compare compatible captures and review findings.

- [Generate a file inventory with Syft and verify Cosign evidence offline](docs/software-assurance.md).
  Upload the results under **Multi-engine results**. Search stored packages
  and versions under **History → Search software inventory**.
  For PostgreSQL deployments, [follow approved software reviews](docs/software-assurance.md#follow-an-independently-approved-review-in-postgresql)
  and receive proposed fix and priority changes without refreshing the inventory date.
  [Monitor a fleet](docs/software-assurance.md#monitor-a-fleet) to track signed reviews, owners, deadlines and notifications across applications.
- Try **Multi-engine results** with `testdata/results.json` to see partial
  coverage or **Krino snapshot** with `testdata/coordination.json` to try
  change requests. Both files are synthetic.
- Bring your own supported package inventory, pod, VM guest export, AI
  inventory, control evidence or Krino assessment. See the
  [file formats and walkthrough](docs/evaluation.md#try-your-own-evidence).
- To try separate roles, run `./quickstart.sh reviewer` privately and sign
  into a second browser profile with that key. Local decisions persist but
  cannot authorize a real change or independently verify a fix.

![My assessments with a stored review exercise and partial result](docs/images/evaluation-workspace.png)

Use a private workstation and sanitized, non-sensitive evaluation data.
Local assessment files and history persist until reset or uninstall.
The file workflow does not launch external scanners, connect to live
infrastructure, authenticate feed freshness or certify compliance.

### Prerequisites and platform coverage

For **Fedora Workstation**, follow the [DNF and rootless Podman setup](docs/evaluation-readiness.md#fedora-workstation). Keep SELinux enabled.

- Tested on Ubuntu 24.04 x86-64 with rootless Podman 4.9.3. Use local
  Podman 4.9 or newer, delegated cgroup v2 CPU, memory and PID controllers,
  and at least 65,536 subordinate UIDs and GIDs. Other versions and
  distributions require validation. Use a current Chromium browser.
- Install Git, Python 3.10+ and tar. Allow two CPUs, 4 GiB RAM with 2 GiB
  available for the build, and 4 GiB free in Podman storage. Initial setup
  requires access to Docker Hub and Go module services.
- **Experimental only** on macOS and Windows. With a prepared rootless
  Podman Machine, try `./quickstart.sh` on macOS or `.\quickstart.ps1` in
  Windows PowerShell. Read the [VM setup and limitations](docs/evaluation.md#experimental-podman-machine)
  first. Neither desktop deployment has been validated. Fedora and enterprise
  Linux acceptance are also pending.

### Manage the evaluation

```sh
./quickstart.sh status
./quickstart.sh logs
./quickstart.sh reviewer          # show the local reviewer key privately
./quickstart.sh stop
./quickstart.sh start --port 8181
./quickstart.sh reset --yes       # delete the evaluation data and start fresh
./quickstart.sh uninstall --yes   # remove the containers, volumes and local image tags
```

Run `./quickstart.sh` again to retrieve the key in a terminal. A healthy
instance is reused. Stopping removes its containers and key. Starting again
creates a new key and reuses the database. To use another port, pass
`--port 8181` or set `KRINO_PORT=8181`. Use the exact printed localhost URL.

**Troubleshooting.** If the port is busy, choose another. If sign-in fails,
check the current key and allow localhost cookies. For a failed startup,
inspect `./quickstart.sh logs` before stopping. Check `podman info`,
subordinate IDs, free space and registry connectivity. Retry after correcting
the problem. Never use sudo, mount a host runtime socket or disable SELinux.

See the [evaluation operations and tests](docs/evaluation.md),
[user guide](docs/guide.md), [deployment gates](docs/deployment-release-gates.md),
[platform storage](docs/platform-storage.md) and
[administrator acceptance checklist](docs/administrator-acceptance.md).
The [release-readiness matrix](docs/release-readiness.md) tracks production
requirements separately.

## Open the assessment dashboard

Run `make build`, then `bin/krino report --snapshot testdata/portfolio.json --format dashboard > dashboard.html`.
Open the local file and choose **Review risks**. See the [workspace guide](docs/assessment-console.md)
for saved results, Excel and printable reports, and the optional certificate-authenticated
Linux review service.

## Try the offline report

Run `make build`, then `bin/krino report --snapshot testdata/portfolio.json --format html > assessment.html`.
Open the local file for a synthetic example with a missing engine, conflicting
proposals and a shared fix. See the [report interface](docs/unified-reporting.md#offline-assessment-reports)
and [current release gates](docs/release-readiness.md) for measured capabilities and limitations.

## Why another scanner

Detection coverage is not the market's problem. Practitioner complaints about
this category are almost entirely about triage and trust:

- A scanner reports 847 findings, the team fixes 12, next week it reports 913.
  People tune out, and a muted scanner is worse than none because it looks like
  coverage.
- Developers are asked to fix things that are not exploitable, with no clarity
  on what "fixing" even means.
- Backport blindness burns real engineering time — vendors have shipped version
  bumps whose only purpose was to quiet a scanner that could not read a
  backported fix.
- CVSS-driven SLAs require chasing roughly half of all findings to catch a
  minority of the ones actually exploited.
- Runtime tools die of alert fatigue in about three months.

So "we find more" is a losing pitch. **"We tell you what to ignore, and show our
work"** is the product, and everything in this repository is built to that:

1. **Static↔runtime correlation.** The CVE report knows which packages were
   actually loaded, which binaries ran, and which sockets listened. "412 CVEs"
   becomes "9 in code that runs, 2 reachable from a listening port."
2. **One asset model.** Container image, running container, VM disk, running VM
   and node all resolve to the same graph of asset → packages → findings →
   runtime evidence. Existing tools bolt VM support onto container-shaped
   schemas and it shows.
3. **A closed loop.** `krino autofix` quantifies what a rebuild clears, builds
   and runs the candidate to prove it still works, and hands back a reviewable
   pull request with the evidence and a pinned rollback — the automated rebuild
   that replaces a ticket, with gates that fail closed. It cannot merge or
   approve its own changes, by construction.
4. **Fix plans, not fixed versions.** Every other scanner says "fixable in
   3.0.7-19.el9" and stops. This one says what changed, whether anything you
   run touches it, what the upgrade drags in with it, and how to prove the fix
   before it merges — including comparing a candidate build against the
   recorded runtime baseline. See [remediation.md](docs/remediation.md).
5. **Prioritization that isn't CVSS.** EPSS, CISA KEV, observed reachability and
   real network exposure, weighted — with every score carrying the arithmetic
   that produced it.
6. **A plan of attack, not a list.** `krino plan` turns findings into a short,
   ordered list of changes, decided with CISA's SSVC model. For each one it
   says whether the flaw is exploited anywhere, whether it can be exploited
   *here* (for Go programs, whether the vulnerable function is even compiled
   in), and what an attacker would get in this deployment, down to what the
   pod's service account could do next. It reconciles other scanners' reports,
   checks signatures and provenance, and publishes VEX. See
   [plan-of-attack.md](docs/plan-of-attack.md).

## What it looks like

```
$ krino triage --bundle testdata/example-bundle.json

5 findings — 1 to act on now, 2 to schedule, 1 monitored, 1 suppressed

SCORE  ACTION    RULE            PACKAGE             REACHABILITY    ASSET
92.5   act_now   CVE-2021-44228  log4j-core 2.14.1   loaded          container_image:sha256:9f2c1b0e
62.8   monitor   CVE-2023-4911   glibc 2.34-60.el9   installed_only  container_image:sha256:9f2c1b0e
61.2   schedule  CVE-2018-18074  requests 2.19.1     loaded          running_container:2f1c-payments-7d9
49.3   schedule  CVE-2022-37434  zlib 1.2.11-39.el9  installed_only  container_image:sha256:9f2c1b0e

[schedule] CVE-2018-18074 on requests 2.19.1 (61.2)
  - EPSS 0.017 (1.7% chance of exploitation in 30 days)
  - this package's code was loaded into a running process
  - workload is reachable from outside the cluster
  - CVSS base 8.1
  - package is not in the image: it was added at runtime, so rebuilding the image will not remove it
  → fix: upgrade to 2.20.0 in whatever installs it at runtime; a new image will not help

Set aside (1):
  CVE-2024-2511 on openssl-libs 3.0.7-18.el9 — vendor states not affected
  (vulnerable_code_not_present) per https://access.redhat.com/.../cve-2024-2511.json
```

A CVSS 9.8 in zlib that nothing ever loaded ranks below a CVSS 8.1 in a package
that was pip-installed at runtime into an internet-facing pod. That inversion is
the whole point.

## Try it

Against a real image, right now:

```
krino scan mcr.microsoft.com/dotnet/runtime-deps:8.0.0-bookworm-slim --output scan.json
krino plan --bundle scan.json
```

That pulls the image over the OCI distribution spec, reads its package
databases and Go programs, downloads the advisory data and CVE records it
needs, and turns what it found into a plan: for this image, 494 findings
become 6 actions, and one rebuild closes 239 of them. Trivy and Grype, run the
same day, agree on 467 of those findings, and every difference is explained. See
[scanning.md](docs/scanning.md) and [plan-of-attack.md](docs/plan-of-attack.md).

```
make demo          # both example bundles: a Linux workload, and a Windows estate
make test
```

In a cluster: **not yet.** The operator's control loops and the runtime agent
are not implemented, and no image is published. [`deploy/`](deploy) holds the
manifests they will ship as, so the access Krino asks for can be reviewed
before there is anything to install. The rule those manifests follow: the
default install grants no escalated privilege, and anything stronger — the
runtime agent, an OpenShift SCC, reading pull secrets — is a separate grant an
administrator applies on purpose. See [deploy/README.md](deploy/README.md).

```
krino plan      --bundle FILE [--format text|markdown|json] [--k8s FILE] [--import REPORT] [--vex FILE --vex-author NAME] [--fail-on act]
krino brief     --bundle FILE --finding CVE-2025-15467
krino provenance IMAGE [--signed-by REGEX --signed-by-issuer URL]
krino triage    --bundle FILE [--policy FILE] [--format text|sarif|json] [--fail-on act_now] [--allow-gaps] [--fail-on-stale]
krino urgent   --bundle FILE [--ledger FILE] [--now RFC3339] [--fail-on-breach]
krino reeval   --store DIR [--db DIR] [--offline] [--dry-run] [--fail-on-urgent]
krino explain  --bundle FILE [--about CVE-2021-44228] [--question "..."]
krino feeds    --bundle FILE [--due]
krino validate --bundle FILE
```

Reports are shaped by what the scan found. A customer running nothing but
containers never sees the word "VM"; a Linux-only estate is never told about
Windows servicing. VM components are not installed, and VM permissions are not
requested, unless the cluster actually has VMs.

## Scope

| Target | Inventory | Runtime evidence |
| --- | --- | --- |
| Container images (Docker Hub, Quay, ECR/GCR/ACR, OpenShift internal) | OCI distribution pull, no daemon | n/a |
| Local images | `containers/storage` (Podman, CRI-O) and containerd content store | n/a |
| Running Linux containers | `/proc/<pid>/root` from a privileged DaemonSet — uniform across Docker, Podman, containerd, CRI-O | eBPF |
| Running Windows containers | container layer directories on the node | ETW |
| containerDisk VMs | qcow2 inside the OCI image; the existing image puller reaches it | hypervisor-level only |
| PVC/DataVolume VMs (Linux) | CSI VolumeSnapshot → scanner Job → libguestfs | hypervisor-level only |
| Windows VMs | offline registry hive + CBS servicing state | hypervisor-level only |

Guest-level runtime detection for VMs needs an in-guest agent; the host sensor
sees `qemu`'s syscalls, never the guest's. See [docs/agent.md](docs/agent.md).

## Design documents

| Document | What it covers |
| --- | --- |
| [guide.md](docs/guide.md) | **The user guide:** what to run, when, and how to read the results |
| [plan-of-attack.md](docs/plan-of-attack.md) | **The plan of attack:** what to fix first, whether it is exploitable here, what happens if it is, and the research behind it |
| [architecture.md](docs/architecture.md) | The three engines, what gets wrapped vs. built, where the boundary with a control plane falls |
| [asset-model.md](docs/asset-model.md) | The unified asset graph and why VM support is not an afterthought in it |
| [event-schema.md](docs/event-schema.md) | Agent → control plane contract, backpressure, idempotency |
| [agent.md](docs/agent.md) | eBPF and ETW sensors, learn mode, resource ceilings, kernel skew |
| [windows.md](docs/windows.md) | Windows containers and Windows VM guests end to end |
| [data-sources.md](docs/data-sources.md) | Vulnerability feeds, matching engines, VEX, and the backport problem |
| [feeds.md](docs/feeds.md) | Keeping the data current: per-source cadence, staleness as a first-class state |
| [admission.md](docs/admission.md) | **Registry scanning and admission control:** scan registries before images run, and have Kubernetes refuse or warn about the ones that fail |
| [java-and-ai.md](docs/java-and-ai.md) | **Java libraries and AI workloads:** libraries inside jars and fat jars, AI software, and model files that can run code |
| [browser.md](docs/browser.md) | **Krino in your browser:** `krino ui` scans what you name, shows the explained report and carries out a fix when you press the button, as your own user |
| [credentials-and-harm.md](docs/credentials-and-harm.md) | **Credentials and signs of harm:** keys and passwords left in an image, files deleted in a later layer, miners and back doors, and what Krino does not look for |
| [releasing.md](docs/releasing.md) | **Releases:** how to check a download is genuine, rebuild it to the same bytes, and how a release is made |
| [security-review-brief.md](docs/security-review-brief.md) | **For an independent security reviewer:** what to look at first, what has been tested, and where the authors are least sure |
| [sign-in.md](docs/sign-in.md) | **Signing in and permissions:** Krino accounts, or your identity provider by OpenID Connect, SAML or LDAP (Entra ID, Google, AWS, Okta, Keycloak, Active Directory); built-in and custom roles, groups kept in step with your directory, per-person permissions, and an Administration tab to set it all up |
| [ai-security.md](docs/ai-security.md) | **AI security and guardrails:** the security review of each AI workload, where each check comes from, and what is left to a person |
| [benchmark.md](docs/benchmark.md) | **How accurate is it:** Krino, Trivy and Grype measured on 22 images against what Debian, Alpine, Canonical, Red Hat, SUSE, Oracle, AlmaLinux and Amazon themselves say, with the method and the limits |
| [auditor-reports.md](docs/auditor-reports.md) | **Papers for auditors and regulators:** FedRAMP vulnerability reports, EU Cyber Resilience Act draft notices and PCI DSS evidence, written from a scan |
| [console-and-command-line.md](docs/console-and-command-line.md) | **The console and the command line:** every task both ways, and what is only on one side |
| [bill-of-materials.md](docs/bill-of-materials.md) | **A software bill of materials:** everything a scan found installed, as CycloneDX 1.6 or SPDX 2.3, from the console or `krino bom` |
| [fix-options.md](docs/fix-options.md) | **Fix options and Ansible playbooks:** the ways to fix each thing, smallest change first, and playbooks that do the smallest one and prove it |
| [ai-model.md](docs/ai-model.md) | **Connecting your own AI model:** ask Claude, OpenAI, Azure OpenAI or a private model about what a report shows, what is sent, and how answers are checked |
| [integrations.md](docs/integrations.md) | **Connecting clusters and registries:** OpenShift, Rancher, EKS, AKS, GKE, Nutanix, vSphere and any Kubernetes, with read-only grants an administrator applies |
| [running.md](docs/running.md) | Running it: Podman hosts, any Kubernetes distribution, CI, air-gapped |
| [remediation.md](docs/remediation.md) | Fix plans: compatibility verdicts, consequences, and proving a fix before it merges |
| [fix-verification.md](docs/fix-verification.md) | Building the fixed image with Podman and running it, so "upgrade to 2.17.1" becomes something you can merge |
| [mythos.md](docs/mythos.md) | Keeping pace when discovery outruns remediation: absorption rate, rebuild impact, the 24-hour lane, and re-evaluation on feed change |
| [gaps.md](docs/gaps.md) | What the market still asks for, checked against what this does |
| [scanning.md](docs/scanning.md) | Scanning a real image: what the collector reads, how matching works, what is not implemented |
| [operator.md](docs/operator.md) | The Kubernetes operator: six kinds, RBAC, what is privileged and what is not |
| [ui.md](docs/ui.md) | The interface: a fix queue, not a CVE list, plus management and compliance reporting |
| [prioritization.md](docs/prioritization.md) | The scoring model, in full, with the rationale for each weight |
| [consensus.md](docs/consensus.md) | Multi-engine agreement as a confidence signal, not a longer list |
| [assistant.md](docs/assistant.md) | The grounded chat assistant and its guardrails |
| [open-core.md](docs/open-core.md) | What is Apache-2.0 and what a commercial layer would be |
| [roadmap.md](docs/roadmap.md) | Sequencing, and what exists today |

## Status

Early. What is implemented here is the part the rest depends on and the part
nobody else ships: the asset model, the agent event schema, the correlation
engine, the prioritization engine, multi-engine consensus, the assistant
grounding layer, and SARIF/JSON reporting — all with tests, over example
bundles you can run.

`krino scan` works end to end today for Debian, Ubuntu and Alpine images and
for rpm images (RHEL and UBI, CentOS, Rocky, AlmaLinux, Oracle Linux, Amazon
Linux 2 and 2023, Fedora, SUSE, openSUSE), plus
npm packages (from lockfiles and as installed under `node_modules`), Python
packages and Go programs inside them, matched against OSV and
enriched with KEV, EPSS, the EU Vulnerability Database's list of exploited
vulnerabilities, and CVE records carrying CISA's SSVC assessments.
`krino plan` turns the result into a plan of attack. `krino scan --cluster`
scans everything running in a cluster through a read-only integration; see
[integrations.md](docs/integrations.md). `krino scan --registry` scans
registries before their images run, and `krino admit`, a Kubernetes admission
webhook, refuses or warns about the ones that fail; see
[admission.md](docs/admission.md). For Red Hat-family images it also
reports what Red Hat has not fixed, from Red Hat's VEX. Java archives and the
remaining rpm distributions are the next pieces; see [scanning.md](docs/scanning.md) for exactly what
is and is not implemented, and [roadmap.md](docs/roadmap.md) for sequencing.

## License

Apache-2.0. The scan engines, agent, operator, SBOM/VEX handling and exports are
intended to stay that way permanently — see [open-core.md](docs/open-core.md).

[Review a proposed repair](docs/repair-plans.md) from the registry vulnerability page, including signed support evidence, candidate edits, test requirements and rollback.
