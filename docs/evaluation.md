# Local evaluation operations

[Disconnected installation from signed service images](offline-console.md)

[Evaluation modes and operator setup](evaluation-readiness.md) · Linux supports `./quickstart.sh demo` and a separately provisioned `live` mode.

**Registry inventories and assessment profiles.** In Integrations, open an authorized inventory export, select repositories or digests and save the expected reports. Import saved results and check missing coverage in My assessments. Follow the [reader setup, resource limits and timer guide](registry-profiles.md). Keep registry credentials outside the browser and evaluation pod.

For authorized package images use the [optional transfer and retention procedure](approved-images.md#transfer-an-authorized-package-image). The default installation has neither registry pull authority nor an archive key.

For **Remediation** and the optional rootless image worker, follow the [container lab and offline verification guide](image-qualification.md). The quickstart has no build or signing authority.

Use the [quickstart](../README.md#try-krino-locally) on a single-user Linux
workstation. The profile runs exactly the checkout's committed HEAD. Uncommitted
source and untracked files are excluded from the build. Trust the checkout
before running scripts. There is one evaluation per Linux account.

## Guided assessment

1. Select **Start assessment** for comprehensive checks or choose a focus.
   The four cards preselect a scope and show compatible inputs.
2. Choose a technology and scope. **Comprehensive assessment** runs all
   applicable checks supported by the selected input. An imported snapshot
   retains its original scope and scanner evidence.
3. Choose a method when more than one is available. Enter an authorized
   target or select a file. **Advanced settings** changes worker sampling.
   For existing single-category workflows, use **My assessments → Native
   assessment** or **Import evidence**.
4. Review the technology, scope, target and limitations. Start only after
   confirming the details. The vulnerability path imports existing results.
   Trivy, Clair, Grype and native live CVE matching are unavailable here.
5. Follow the progress of that job. If the browser disconnects, check
   **History** before submitting again.
6. Open **Review results**. A dash indicates unavailable counts. Review
   incomplete runs, checks awaiting evidence and excluded workloads.
   The executive view counts findings separately from practice failures
   and warnings. Open a group for the individual evidence and next steps.

**Remediation** groups matching component, installed version and proposed
change only where the reported coverage is complete and undisputed.
Practice groups match the evidence field, expectation and corrective action.
Open a group to inspect impact and verification. Existing reviews, exceptions,
testing approvals and rollback evidence remain separate from execution.

Use the sun or moon control to change appearance. Only the theme preference
is stored in the browser. Press **/** to search tasks, **Tab** to navigate
and **Escape** to close dialogs. **Menu** holds secondary navigation on
smaller screens. **All tools → Administration and settings** links to health
and direct assessment forms.

**Integrations** lists capabilities and access requirements. Last capture is
the latest matching asset kind in local history, including imported evidence.
It does not imply a live vendor connection. Generic host and VM records may
lack a vendor-specific kind. Review the original capture to establish identity.

## Configuration and best practices

Choose **Best practices** on the home page. Native checks and authorized
imports share the [assessment rules and workflow](practice-assessment.md).
Guided security checks select hardening. Vendor and industry checks include
operations, performance, resilience, recovery and lifecycle. Compliance uses
the control evidence category. Direct forms retain single-category profiles. Missing
evidence and open scanner coverage remain visible. The separate production
acceptance requirements still apply.

## Native assessment

Choose **Start assessment → Krino evaluation worker** as an analyst.
The running-worker target samples the Go heap and goroutine count three
or eight times, one second apart. It reads the effective UID and projects
only effective capabilities, no-new-privileges and seccomp filter state
from its own Linux process status. It also reads the root mount mode and
the ASLR and hard link settings visible to this process through fixed
procfs paths. These measurements describe the worker's view. They cannot
establish the state of an entire node or cluster. Missing fields stay unknown. Heap
samples exclude the other containers and are unsuitable as a platform
benchmark. No host path, runtime socket or remote target is accepted.

**Kubernetes settings** and **OpenShift settings** apply Krino's posture
checks to the application, workload, cluster and namespace you supply.
Specify exposure or host access. Internet exposure and host access prompt
review. Missing network policy and RBAC evidence stay visible. This
workflow does not contact a cluster. Never enter credentials.

**Cancel sampling** discards in-progress measurements before submission.
The worker accepts one submission at a time. Keep the page open until a
job is submitted. Check **History** before retrying an interrupted request.
After submission the existing database queue handles cancellation and
retention. Open the assessment and choose **Inspect workload and control
checks** for the individual recommendations. Native checks always retain
a vulnerability coverage gap. History and the report banner derive origin
from the submission path. Reimported native snapshots are imported evidence.
Exports alone cannot prove local execution.

Use **System health** to inspect database connectivity, registration,
last worker heartbeat, job activity and the worker scheduling budget.
**Integrations** links to input options and lists live connection
prerequisites. It does not enroll infrastructure or collect secrets.

## Experimental Podman Machine

The desktop launchers have boundary tests only. No Windows or macOS
deployment has passed acceptance yet. Use a disposable private workstation
with host firewall restrictions and no external port sharing. Install Git,
Python 3.10+ and Podman with Machine support. Windows needs the Python
launcher (`py -3`) and a permitted PowerShell script policy. Keep existing
security controls. Use the default rootless VM with at least two CPUs,
4 GiB RAM and 4 GiB free in its Podman storage. For a new machine only,
run `podman machine init --cpus 2 --memory 4096 --rootful=false`.
Start it with `podman machine start` and check `podman machine inspect`.
The guest must have Git, tar, Python 3.10+, a local rootless Podman 4.9+
and delegated cgroups. Some immutable VM images lack these prerequisites.
Use the validated Linux path if the guest or local forwarding is incompatible.

From a trusted checkout of a commit available on GitHub, run
`./quickstart.sh` on macOS or `.\quickstart.ps1` in Windows PowerShell.
Use the same command with `status`, `logs`, `reviewer`, `stop`,
`reset --yes` or `uninstall --yes`. For another port, append
`--port 8181` on start. The bridge fetches the exact public commit inside
the VM on first use and keeps a clean checkout per revision under
`~/.local/share/krino-evaluation` inside the VM. Uninstall leaves those
source checkouts intact. Database volumes belong to the VM. Deleting the
VM deletes them. There is no direct remote Podman connection or host
source mount into containers.

The host checks the VM binding, local TCP listeners and readiness instance
ID before displaying a key. A failed host check during startup can stop
the instance. Check `podman machine ssh` and the guest prerequisites, the
host loopback listener and port conflicts. Never work around failed checks
by binding to all interfaces. Desktop acceptance requires a real first
start, repeat start, browser login, native check, review, restart, history
readback, port conflict, reset and uninstall on each OS. Record OS,
architecture, provider, Podman versions and redacted pass/fail results.

## Try your own evidence

Use sanitized exports from authorized test systems. Work in a private
browser profile. The **My assessments** link at the top of the demo opens
a separate local PostgreSQL tenant. The two workspaces never share jobs
or review history. The database is persistent, with no application-level
encryption of the submitted files. Use encrypted local storage. Keep
secrets, customer information and production records out of the evaluation.

### Five-minute walkthrough

1. Sign in at the printed localhost address with your analyst key. Open
   **My assessments → Import evidence**. Start with **Multi-engine results** and choose
   `testdata/results.json`. This synthetic checkout example includes missing
   coverage. Select the authorization checkbox and **Start assessment**.
2. Open the partial result, inspect **Review risks** and expand a finding.
   Compare its individual source claims. **Reports** downloads the stored
   input, normalized snapshot, review history or derived reports. A complete
   job means the supplied evidence was processed within its declared scope.
   Krino has no independent proof that a submitted scan ran or its feed is current.
3. Return to **My assessments → Import evidence**. Choose **Krino snapshot** and select
   `testdata/coordination.json`. Open a DEMO-123 finding. Use **Next step**
   to assign an owner and due date or request a testing review. Supply a reason.
4. Run `./quickstart.sh reviewer` in a private terminal. Open a separate
   browser profile and sign in with the reviewer key. Open the same job
   and finding. Approve or reject the request. Reload in the first window
   to see the decision. Assigned owners can submit a closure evidence digest
   after approval. The reviewer can return it or acknowledge the matching
   digest. Reopen a reviewed case to continue. These are human decisions
   only. The local operator controls both keys. They confer no independent
   verification or permission to execute changes.
5. Submit a newer export of the same scope. Use **Compare with…** on the
   newer entry. Application, asset, kind and expected engines must match.
   Compare the counts and download JSON for the instance-level changes.
   An absent observation does not prove remediation. Repeated uploads of
   identical normalized evidence share the same decision history.

### Choose an input

| Input | Accepted data |
|---|---|
| Configuration and best practices | [Configuration export](practice-assessment.md#evidence-contract) with up to 256 assets. Choose an optional exact technology and category. The worker retains the projected evidence and file digest. |
| Multi-engine results | [krino.results/v1](unified-reporting.md) with image manifest digest, matching component inventory and embedded engine records. Individual vendor JSON files need the envelope. |
| Krino snapshot or bundle | Unsigned krino.snapshot/v1 or native bundle. Native bundles are projected onto the report's vulnerability and posture model. |
| Linux package inventory | A Debian status file, four-column dpkg-query export or two-column RPM export. Select an OS release and provide the correct capture time. |
| Windows inventory | JSON array with PackageName and PackageState from the supported DISM export. Ambiguous and pending packages fail validation. |
| Pod | A single exported Kubernetes or OpenShift v1 Pod JSON object with UID, namespace and creation time. Supply the cluster name. Optionally attest Restricted Linux 1.22+ or OpenShift restricted-v2 4.18 applicability. Remove secrets before selecting a file. |
| OCI image configuration | Sanitized image configuration JSON, with OS, architecture and user. This does not process layers or invoke a vulnerability scanner. |
| vSphere HA and VMware Tools | A [sanitized property projection](practice-assessment.md#configuration-projections) and vSphere version. No session, credentials or endpoint required. |
| VM | The guest object described in [collection](collection.md), with management identity and installed inventory. Select only the inner guest object, without the items envelope. |
| AI workload | The inference object from [collection](collection.md) with inventory and model metadata. Never upload actual models. |
| Control evidence | XCCDF 1.2 results, OVAL, STIG CKL, OSCAL assessment results or POA&M. Supply the exact target ID or subject UUID. This does not execute benchmark content or certify compliance. |

Individual inventory and control exports require the application, target
identifier and original capture time in the browser's local time zone.
These records are assessed for posture or control evidence. They stay
partial because no vulnerability assessment is supplied. See the
[collection contract](collection.md) for exact schemas and format limits.

The workspace retains the submitted snapshot or results envelope. For
individual workload files, controls and native bundles it retains a projected
snapshot. Keep source files separately. Limits apply per local evaluation
database (48 jobs, including failed and cancelled jobs) and per input
(4 MiB, 2,000 coverage rows, 2,000 findings and 4,000 checks, plus
format-specific limits). Only queued or running jobs can be cancelled.
Export everything needed before reset or uninstall. Both operations remove
the database, including review records. Stop and restart preserve it.

## What starts

1. The launcher checks local rootless Podman, mappings, delegated resources,
   storage and loopback port. It builds three image targets from an allowlisted
   archive of committed files on first use or after a new commit.
2. PostgreSQL 17 bootstraps on a private Unix socket. The one-shot worker
   verifies the demo snapshot. A separate local tenant uses manager,
   worker and console logins. Runtime peer authentication excludes bootstrap
   and migration roles. No database port is published.
3. A network-isolated processor uses the private database socket to check
   submissions, run queued jobs, reconcile expired leases, read back verified
   results and record role-bound decisions. The browser service only sees
   the read-only sample and a private application socket. It never mounts
   PostgreSQL storage or its socket. All three containers run as UID 70 with
   resource limits, read-only roots, dropped capabilities and no new privileges.
4. Startup checks database and processor readiness. The web service publishes
   only IPv4 loopback and generates separate per-start keys in private tmpfs.
   Keys are displayed only on an interactive terminal. Never share terminal
   recordings. Secure cookies use the browser's localhost exception. Never
   forward the port, proxy this service or use a shared workstation.

The database and exchange use named volumes `krino-eval-data` and
`krino-eval-exchange`. Separate peer and channel volumes carry local sockets. A repeated start keeps an already healthy instance.
Use `./quickstart.sh stop` and start again to rotate both keys. Status returns
nonzero if either service is unavailable. If PostgreSQL goes down, the
already loaded sample remains static until restart. Run `./quickstart.sh`
to recover. A corrupt database or mismatched snapshot prevents fresh startup.
Use `reset --yes` only when the data can be discarded. Uninstall leaves shared
base images and build cache intact. For a busy port, check
`podman port krino-eval-web` and choose a free unprivileged port. If Podman
reports missing mappings or cgroup delegation, ask the host administrator to
provision those prerequisites and start a new login session.

## Reproduce the checks

Run these in a clean clone on a **disposable** account. The lifecycle test
intentionally invalidates one synthetic job reference, tests failure handling,
resets the evaluation and uninstalls it. It refuses existing evaluation data.

```sh
scripts/test_evaluation.sh
go test -race ./cmd/krino-local ./cmd/krino-eval ./internal/console ./pkg/report
```

For browser checks on a running instance, use a CPython 3.12 Linux x86-64
virtual environment outside the checkout with the pinned test dependencies.

```sh
python3.12 -m venv "$HOME/krino-browser"
"$HOME/krino-browser/bin/python" -m pip install --require-hashes --only-binary=:all: -r scripts/evaluation-browser-requirements.txt
"$HOME/krino-browser/bin/python" -IB scripts/evaluation_browser.py --sandbox --chromium /usr/bin/google-chrome
```

Pass `--capture` to refresh the demo screenshots. Only use
`--fresh-workspace` on a new disposable database. It adds assessment and
review records, tests changed scope and partial coverage and enables the
workspace and native screenshots with `--capture`.
The hosted evaluation workflow runs these browser checks inside the lifecycle
test without capture or artifact upload. It uses the runner's installed Chrome.
Test-only dependencies are Playwright (Apache-2.0), greenlet (MIT and PSF-2.0),
pyee (MIT) and typing-extensions (PSF-2.0). They are absent from all runtime images.
The [Containerfile](../deploy/evaluation/Containerfile) pins the official Go
builder and PostgreSQL Alpine images by manifest digest. Existing Go modules
are checked against go.sum. No image redistribution or production signing
is authorized. Review Alpine component notices, Go and PostgreSQL licensing
and [integration policy](third-party-integration-policy.md) before redistribution.

## Scope

The rehearsal, historical false-positive example, runtime context and draft
control actions are synthetic. The saved demo scanner records have no live feed
or workload provenance. Missing evidence remains visible. The CLI and
certificate-authenticated platform are separate workflows. All 17
[administrator gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates)
remain separate, including actual concurrent Trivy, Clair, Grype and native
Krino workload assessment, detection accuracy and performance evidence.

### Optional build review

Keep the rootless quickstart unchanged for a clean checkout. The demonstration does not provision private feeds, image pull authority or a builder. Use the [disposable two-role Python exercise](image-qualification.md#approve-the-coordinated-python-candidate-in-chromium) separately. Public fixture intelligence exercises orchestration. Unavailable scanners, stale data and absent attestations leave coverage incomplete. Never attach private credentials to the public workflow.

## Choose the evaluation scope

* **Demonstration** uses the documented rootless quickstart with example reports. No private feed authority or cloud login is required.
* **Live assessment** requires separately provisioned pull permission, approved worker inputs and current per-engine evidence. The console shows missing coverage. A default installation cannot independently assess a registry workload.
* **Engineering qualification** uses disposable test identities, approved public application inputs and explicit construction approval. The same-workload private acceptance exercise requires independently managed assessment identities and signed observations at all three phases.
* **Production** remains disabled. No evaluation permission authorizes promotion or deployment.

## Offline installation and maintenance

* [Signed service images and private scanner or build inputs](offline-console.md) cover separate site-bound input transfers with `./quickstart.sh delivery`. Verify each transfer before installation. No public download is needed for a fully staged start.
* [Database backup and upgrade rehearsal](evaluation-recovery.md#back-up-and-rehearse-an-upgrade-from-the-launcher) use `./quickstart.sh maintenance`. The rehearsal verifies a signed recovery point in a disposable PostgreSQL copy and never replaces an active volume.

## Try an isolated registry and sample application

Use a **fresh disposable Linux account** with rootless Podman, Netavark and Aardvark DNS, OpenSSL 3, Git, Python 3.11+ and a clean reviewed checkout. Allow at least 8 GiB RAM for the optional worker and services, 4 GiB free in image storage plus build cache and 64 MiB private scratch. Use approved build mirrors or previously prepared images. This setup is optional. The ordinary synthetic demonstration requires no private registry.

```sh
./quickstart.sh doctor
./quickstart.sh sample review
```

Review the two fixed linux/amd64 manifest digests. These are **synthetic, non-executable application images** containing minimist 1.2.5 and 1.2.6 package metadata. The worker uses one historical advisory. This exercise does not assess a customer application or provide a current feed. If this exact fixture and the isolated registry are authorized, run the following from a private terminal.

```sh
./quickstart.sh sample start --authorize-example
./quickstart.sh status
```

The command creates a read-only fixture registry on a private internal bridge with no published registry port. It generates a temporary TLS key and separate random reader and pull credentials. Only the short-lived reader receives discovery credentials and the local manager socket. The relay can request only the two approved manifests and their content. The scanner volume contains the policy and historical advisory archive, with no application archives. The registry accepts only fixed GET routes for twenty minutes. The setup refuses a previous console database, conflicting bridge or existing grant. It does not submit an assessment.

1. Open localhost using the displayed access key. Open **Integrations** and select **sample**, then **example/minimist**. Confirm the two digests match the review.
2. Select the sample images and choose **Scan selected images**. Check the historical feed status. Select Krino and submit. Watch acquisition, inventory and assessment, then open the partial results. An unselected or unavailable engine contributes no evidence.
3. Compare the two versions and review the explanation. A missing match against one advisory cannot establish vulnerability closure. Save any needed records before retirement. If setup fails or the twenty-minute grant expires, stop and clean up the example. Do not extend the feed date to recover service.

### Retire or upgrade the example

Stop services first. Use cleanup only after confirming this is the disposable exercise account. Cleanup removes the separately labelled sample registry, its internal network, sample credentials and input volumes. It leaves database records and cached images in place. If cleanup encounters an unrelated resource it refuses to remove it.

```sh
./quickstart.sh stop
./quickstart.sh sample cleanup --yes
```

For upgrade tests, retain the original checkout and images, [back up and rehearse the target revision](evaluation-recovery.md#back-up-and-rehearse-an-upgrade-from-the-launcher), then repeat the exercise with the target revision using another clean account. Never run the new binary against the old volume to test a downgrade. If the exercise records are disposable and deletion is authorized, `./quickstart.sh uninstall --yes` removes them. After confirming ownership use `podman image rm localhost/krino-eval-sample-registry:local` to retire the optional registry image. Application services, external private media and shared build caches have separate custody.
