# Krino user guide

This guide is for the people who run Krino: developers, platform engineers and
security engineers. It covers what to run, when, and how to read the results.
Everything in it works today. Features that are designed but not built are
listed at the end, so you know what not to look for.

New to Krino? Start with [Krino in plain English](overview.md), a short overview of what it is for.

## Start with one command

`krino assess IMAGE` scans, decides what needs fixing and explains every
vulnerability in plain language, in one step. It also takes `--registry NAME`
and `--cluster NAME`. See [Assess](assess.md). The rest of this guide covers
the individual commands behind it.

## The idea in one minute

Krino checks the software inside a container image for known security
problems. Instead of handing you a list of hundreds, it ranks them by what
attackers are actually doing, and it sorts them into four piles:

| Pile | What it means | What to do |
|---|---|---|
| **act now** | Being exploited somewhere, or very likely to be | Fix it, or cut off its exposure, today |
| **schedule** | Real, but not urgent | Put it in the normal work queue |
| **monitor** | Low risk today | Nothing yet; Krino will tell you if that changes |
| **suppressed** | The vendor says it does not apply, with a document to prove it | Nothing; the reason is recorded |

Then it turns them into a **plan of attack**: a short list of changes, in
order, each with a deadline and an owner. For every one it answers the
questions a scanner leaves open: is anyone exploiting this, can it be exploited
*here*, and what would an attacker get if it were.

For each fix, Krino can build a copy of your image with the fix applied, run
it in a sealed sandbox, and tell you whether your application still works.
Then it can open a pull request with that evidence attached.

A typical routine:

1. **Every build:** scan in CI, run `plan`, and fail the build if anything is rated Act.
2. **Every day:** check the fast lane — the few problems with a deadline.
3. **Before you take a fix:** test it with `verify`.
4. **When a new base image comes out:** compare with `rebase`, then let `autofix` propose the change.
5. **Every hour:** let `reeval` re-check stored results against new vulnerability data.
6. **Every month:** check with `absorb` whether you are fixing problems faster than they arrive.

## Before you start

**You need:**

- **Go 1.27 or later**, to build Krino. No binaries are published yet.
- **Network access** to your image registry and to the data hosts:
  `osv-vulnerabilities.storage.googleapis.com` (vulnerability data),
  `cveawg.mitre.org` (CVE records with CISA's assessments) and
  `endoflife.date` (support dates). Offline use is covered below.
- **Podman, running rootless**, but only for testing fixes (`verify` and
  `autofix`). Scanning needs no container engine at all.
- **Optional:** `cosign` (Sigstore), to verify image signatures; Trivy or
  Grype, if you want their results compared with Krino's.

**Build it** from a checkout of the repository:

```
go build -o krino ./cmd/krino
sudo mv krino /usr/local/bin/      # or anywhere on your PATH
krino version
```

**What Krino can read inside an image today:**

- Operating system packages on **Debian, Ubuntu and Alpine** images
- **rpm** packages on **Red Hat (RHEL and UBI), CentOS, Rocky, AlmaLinux,
  Oracle Linux, Amazon Linux 2 and 2023, Fedora, SUSE Linux Enterprise and
  openSUSE** images, including the images OpenShift itself is built from
- **npm** packages, from lockfiles
- **Python** packages
- **Go programs**: the modules and Go version they were built with, and the
  functions they contain, which is how Krino tells whether a Go flaw's
  vulnerable code is in the program at all

It also notes what would help an attacker who got in: whether the image runs
as root, ships a shell, a package manager or download tools, or has setuid
programs. And it looks in the registry for signatures and provenance.

Python libraries and Go programs that an OS package installed (Red Hat's
`python3-urllib3`, Debian's `python3-requests`) are judged by the
distribution's advisories for that package, not by upstream's: distributions
backport fixes without changing the upstream version number, so the upstream
advisory would report flaws that are already fixed.

For Red Hat-family images (RHEL and UBI, CentOS, Rocky, AlmaLinux) Krino also
reports what Red Hat has **not** fixed: flaws it lists as affected with no fix
yet, fixes it has deferred, and ones it will not fix or considers out of
support. These come from Red Hat's VEX data. The first scan that needs it
downloads Red Hat's archive once (about 460 MB, three to four minutes) and
keeps a 3 MB index; later scans fetch only what changed. `--redhat-unfixed=false`
turns it off.

Fedora records CVEs only for some of its updates, so a Fedora result is a
lower bound and is reported with a gap. Other rpm distributions (Photon,
openEuler) are read but not yet matched: Krino lists their packages and
reports the image as **not fully checked** rather than clean.

## 1. Scan an image

```
krino scan registry.example.com/team/app:1.4 --output app.json
```

Krino pulls the image straight from the registry, reads its package lists,
matches them against vulnerability data and prints a report. The first run
downloads the vulnerability data it needs and caches it, on Linux in
`~/.cache/krino/db`. Later runs reuse it and refresh it once a day.

`--output app.json` saves the full result as a **bundle**. Every other command
reads bundles, so save one whenever you scan.

### Reading the report

The report opens with a one-line summary, then a table, ranked by score:

```
5 findings — 1 to act on now, 2 to schedule, 1 monitored, 1 suppressed

SCORE  ACTION    RULE            PACKAGE             REACHABILITY    ASSET
92.5   act_now   CVE-2021-44228  log4j-core 2.14.1   loaded          container_image:sha256:9f2c…
61.2   schedule  CVE-2018-18074  requests 2.19.1     loaded          running_container:2f1c…
```

Below the table, each finding explains itself: why it ranks where it does, the
fix, and how risky the fix is:

| Fix rating | Meaning |
|---|---|
| **mechanical** | A patch-level change that should not affect your application |
| **review** | Something changed that your code might use; check before you ship |
| **breaking** | A major version change; expect to change code |
| **unknown** | Krino cannot tell; test it |

**Reachability** says whether the vulnerable code was seen running. A plain
image scan has no runtime information, so it shows `unobserved`. Krino never
treats unobserved as safe: it ranks those findings as unknowns, not as unused.

### When Krino could not read everything

If part of an image could not be read, Krino says so in the report, for
example: *"105 rpm packages from amzn 2023 were inventoried but not checked"*.
That is a gap, not a clean result. Treat an image with gaps as **not
fully checked**.

### Output formats

| Flag | Use it for |
|---|---|
| `--format text` | People (the default) |
| `--format json` | Other tools and scripts |
| `--format sarif` | GitHub code scanning and other SARIF viewers |

## 2. Get a plan of attack

```
krino plan --bundle app.json
```

The plan turns findings into **actions**: one change that closes many
findings. Ninety vulnerabilities in one image are usually a handful of
changes. A typical plan:

```
$ krino plan --bundle runtime-deps.json --owner-default team-payments
PLAN OF ATTACK  mcr.microsoft.com/dotnet/runtime-deps:8.0.0-bookworm-slim
494 findings → 6 action(s) · 0 not exploitable here · 0 suppressed
The first 3 action(s) close 61% of what is left · 5 Track*, 1 Track · 0 overdue

 1  TRACK*  due 2027-01-21 17:58 UTC (in 44d)   Rebuild on a patched debian 12 base image (current point release 12.15): updates 24 packages
    closes 239 (8 Track*, 231 Track) · owner team-payments (guessed from default) · change risk low · fix test: not tested yet
    Why this rank      CVE-2025-15467 has a public exploit; it is a memory corruption; one change closes 239 findings
    Exploited?         A public exploit exists; no confirmed attacks; EPSS gives a 75% chance of exploitation attempts in the next 30 days
    Exploitable here?  Possible: not confirmed either way (vulnerable code, attack path, user action unknown)
    If exploited       An attacker could corrupt the program's memory, which can crash it and often lets an attacker
                       run their own code, as root (the image sets no user, so it runs as root). Here that is worse
                       because the program runs as root, …; a shell (/usr/bin/bash) is there to run further
                       commands; a package manager (apt) can install attack tools.

 2  TRACK*  due 2027-01-21 17:58 UTC (in 44d)   No fix yet for glibc: part of the base system, so it cannot be removed; contain it and watch for a fix
 …
 6  TRACK   review by 2027-03-07 17:58 UTC (in 89d)   Watch 23 unfixed package(s): no fix is published and nothing here needs work yet; …
```

This is a real run, on Microsoft's public .NET image from November 2023, with
vulnerability data as of 7 December 2026. Of its 494 findings, 239 have a fix
published in Debian, and one rebuild takes them all. Of the 255 with no fix
yet, 175 need nothing today and sit on one watch item instead of 175 tickets.
The other 80 are in four packages the plan says to contain and watch; all four
are part of the base system, so the plan does not suggest removing them.

### How actions are ordered

Each action gets a decision from **CISA's SSVC** model, the one US federal
agencies use:

| Decision | What CISA says to do | Default deadline |
|---|---|---|
| **Act** | Remediate as soon as possible | 72 hours (24 if internet-facing) |
| **Attend** | Sooner than standard timelines | 14 days |
| **Track\*** | Standard timelines, and watch closely | 45 days |
| **Track** | Standard timelines | 90 days |

The decision comes from four questions: is it being exploited, can the attack
be automated, how much control does it give, and how much does the system
matter. Krino answers the first three from CISA's own published assessment
where one exists, and says when it had to infer or assume. Only you can answer
the fourth: label workloads `krino.dev/mission=low|medium|high`, or pass
`--mission`. Until you do, the plan says it assumed medium.

### Read one finding in full

```
krino brief --bundle app.json --finding CVE-2025-15467
```

A brief answers four questions, each with its evidence:

- **What kind of flaw?** For example "memory corruption (from CWE-787)", and
  what the attack needs.
- **Is anyone exploiting it?** From CISA's catalogue of exploited flaws, CISA's
  assessment and published exploits, with each source listed.
- **Can it be exploited here?** A list of checks (✓ met, ✗ not met, ? unknown),
  then a verdict: yes, likely, possible, unlikely or no.
- **What happens if it is?** What the flaw gives an attacker, then what this
  deployment adds, such as running as root, a shell, or a service account that
  can read Secrets, and what limits it.

### Findings that do not apply here

Some findings are listed under **NOT EXPLOITABLE HERE** with a reason instead
of becoming actions:

- **The vulnerable function is not in the program.** For Go programs Krino
  reads the program's function names. The Go linker removes code nothing can
  call, so if the vulnerable function is not there, the flaw cannot be reached.
- **The package is kernel code in a container image.** Containers use the
  host's kernel, so these are the node's to fix.

Publish these, and every other finding, as a VEX document:

```
krino plan --bundle app.json --vex app.vex.json --vex-author "Example Corp"
```

### Add where it runs

Exposure and blast radius come from the cluster. Ask an administrator to
export the objects, then pass them in:

```
kubectl get pods,deployments,services,ingresses,serviceaccounts -A -o json > workloads.json
kubectl get roles,rolebindings,clusterroles,clusterrolebindings -A -o json > rbac.json
krino plan --bundle app.json --k8s workloads.json --k8s rbac.json
```

The plan then knows which workloads run the image, whether they are reachable
from the internet, which Secrets they can read, and what their service account
could do to the rest of the cluster. Krino needs no cluster access for this.

Or let Krino read the cluster itself with a read-only integration (section
13); `krino scan --cluster` writes the objects file for you.

### Compare with other scanners

If your organization also runs Trivy or Grype, pass their reports in:

```
krino plan --bundle app.json --import trivy.json --import grype.json
```

The plan says where the scanners agree, explains each difference it can (for
example, a match on NVD data only, or a package one tool read and another did
not), and names a single fix where they suggested different ones.

### Check where an image came from

The scan looks for signatures, provenance and SBOMs. To check who signed an
image, for example a new base image before you move to it:

```
krino provenance registry.example.com/base:1.2 \
  --signed-by 'https://github.com/example/base/.*' \
  --signed-by-issuer https://token.actions.githubusercontent.com
```

A signature is reported as verified only when you name the signer and `cosign`
is installed. The plan also says whether the OS release, and the Go version
that built each program, still get security fixes.

### Gate a pipeline on the plan

| Flag | Fails when |
|---|---|
| `--fail-on act` | An action is rated Act (or `attend`, `track*` for stricter gates), or a malicious package is found |
| `--fail-on-overdue` | An action is past its deadline |
| `--fail-on-unsupported` | The OS release or a toolchain no longer gets security fixes |
| `--fail-on-unsigned` | The image's signature was not verified |

`--format markdown` writes the plan for a ticket or pull request.

How the plan reaches each answer, and the research behind it, is in
[plan-of-attack.md](plan-of-attack.md).

## 3. Private registries

Krino uses the first credentials it finds, in this order, and prints the
order it tried:

1. Flags: `--username` with `--password-stdin`, or `--token`
2. Registries you added with `krino integrate add registry` (and the ECR, ACR
   or Artifact Registry access of an `eks`, `aks` or `gke` integration); see
   [integrations.md](integrations.md)
3. A Kubernetes pull secret: `--pull-secret regcred.yaml` (the Secret as YAML
   or JSON, or a bare `.dockerconfigjson`)
4. A credentials file: `--auth-file auth.json`
5. Podman's login (`podman login` stores it), then Docker's
6. No credentials, for public images

```
echo "$REGISTRY_TOKEN" | krino scan registry.example.com/team/app:1.4 \
    --username ci-bot --password-stdin --output app.json
```

- Use `--password-stdin`, never `--password`: a password on the command line
  is visible to anyone who can list processes on the machine.
- Use `--anonymous` to ignore all stored credentials.
- Use `--ca-cert ca.pem` for a registry with an internal certificate
  authority.
- Credentials are never logged, never written into the report and never
  stored in a bundle.

## 4. Gate your CI pipeline

```
krino scan "$IMAGE" --fail-on act_now --format sarif > results.sarif
```

- **`--fail-on act_now`** makes the command exit with an error when anything
  needs action now.
- **`--fail-on schedule`** is stricter: it also fails on anything in the
  schedule pile.
- **The gate also fails when part of the image could not be read**, because an
  image that was not fully checked has not passed. Add `--allow-gaps` only if
  you accept that deliberately, for example for a distroless image with no
  package list.

In GitHub Actions, upload the results even when the gate fails:

```yaml
- run: krino scan "$IMAGE" --fail-on act_now --format sarif > results.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: results.sarif }
```

**To refuse results from out-of-date vulnerability data**, save a bundle and
gate on it:

```
krino scan "$IMAGE" --output app.json
krino triage --bundle app.json --fail-on-stale
```

`krino feeds --bundle app.json` shows how old each data source behind a
bundle is.

## 5. Work the fast lane

The fast lane is the short list of problems that have a **deadline** rather
than a rank. Check it every day:

```
krino urgent --bundle app.json
```

**What gets in:**

- Anything in CISA's catalogue of vulnerabilities **known to be exploited**,
  unless Krino has positive evidence that the code is never used
- A **high predicted chance of exploitation** (50% or more) on something
  reachable from the internet

**The deadline:**

- 24 hours for anything reachable from the internet
- 72 hours for everything else
- CISA's own due date, when that is sooner

An image scanned on its own carries no information about where it runs, so
its entries get the 72-hour clock.

Each entry shows its deadline, the fix, and what you can do right away if the
fix cannot ship in time:

```
CVE-2021-44228 OVERDUE by 88d12h log4j-core 2.14.1            payments
    · listed in CISA KEV, and an agent saw this code running
    due 2026-09-04T09:00:00Z (internet-facing: 24h0m0s from first sighting)
    ledger key: container_image:sha256:9f2c1b0e|CVE-2021-44228|img-log4j
    fix: upgrade to 2.17.1
    if the fix cannot land in time: narrow the ingress or network policy …
```

### Closing an entry

A deadline ends in one of three ways, and never in silence:

- **Fixed:** ship the fix. The next scan no longer finds the problem.
- **Mitigated:** you removed the exposure while the fix is prepared.
- **Accepted:** a named person decided to carry the risk, until a set date.

Anything else is a **breach** once the deadline passes. Saying you are working
on it (`acknowledged`) is recorded, but it does not stop the clock.

Record mitigations and acceptances in a **ledger** file. Copy each entry's
`ledger key` from the output:

```json
[
  {
    "key": "container_image:sha256:9f2c1b0e|CVE-2021-44228|img-log4j",
    "state": "mitigated",
    "by": "sam",
    "note": "ingress withdrawn while the upgrade is reviewed"
  },
  {
    "key": "container_image:sha256:9f2c1b0e|CVE-2023-4911|img-glibc",
    "state": "accepted",
    "by": "dana",
    "note": "compensating firewall rule; vendor fix due in January",
    "until": "2027-01-31T00:00:00Z"
  }
]
```

```
krino urgent --bundle app.json --ledger answers.json --fail-on-breach
```

| Field | Required | Meaning |
|---|---|---|
| `key` | yes | The entry's `ledger key` |
| `state` | yes | `acknowledged`, `mitigated` or `accepted` |
| `by` | yes | Who made the decision |
| `note` | no | Why |
| `until` | for `accepted` | When the acceptance expires; after that it counts as a breach |

`--fail-on-breach` exits with an error when anything is past its deadline with
no answer, so it can drive an alert. Krino refuses a ledger entry with no name,
and an acceptance with no expiry date.

## 6. Test a fix before you take it

```
krino verify --bundle app.json --finding CVE-2024-28085
```

`--finding` takes a CVE ID, or a finding's ID or ledger key. Krino then:

1. Writes a Containerfile with just the fix applied, to `./.krino/fix-<finding>/`
2. Builds it with Podman
3. Checks that the package really changed
4. Starts it in a sandbox: no capabilities, read-only filesystem, no network,
   running as the image's own user
5. Reads what happened and gives a verdict

| Verdict | Meaning | What to do |
|---|---|---|
| **pass** | The requested checks passed | Review the candidate before approval |
| **pass_with_warnings** | It works, but printed something worth reading (often a deprecation) | Review the warnings and any skipped checks before approval |
| **incompatible** | It broke, and the cause points at the fix | Read the symptoms; plan code changes or a different version |
| **failed** | It broke, for a reason Krino cannot tie to the fix | Review the symptoms on the isolated worker |
| **inconclusive** | The test could not complete (no Podman, no network, rootful Podman) | Fix the environment and run it again; this says nothing about the fix |

An inconclusive verification returns a nonzero exit code. Saved results now
require matching asset, package and target evidence. Re-run legacy tests.
See [automation and saved evidence](fix-verification.md#automation-and-saved-evidence).

Useful options:

- **`--dry-run`** prints the Containerfile and Podman commands without
  running anything.
- **`--smoke-test "/usr/local/bin/selftest"`** runs your own check inside the
  candidate. Without one, Krino can only prove the image builds and starts.
- **`--network`** gives the candidate network access, if your smoke test
  needs it.
- **`--containerfile ./Containerfile`** tests moving to a new base image by
  rebuilding your application on it.

**Krino only builds with rootless Podman.** Building runs the image you are
testing, so it must run as your own unprivileged user. If Podman is running as
root, `verify` stops with an `inconclusive` verdict. If an administrator has
decided rootful Podman is acceptable on a build machine, they can pass
`--allow-rootful-podman`.

Krino also refuses to build when a package name or version in the image
contains characters its format does not allow. That means the image's own
data is malformed or hostile. Treat that image as suspect.

## 7. Move to a new base image

When a newer base image is published, find out what it changes before you
switch:

```
krino rebase registry.example.com/team/app:1.4 --list-tags
krino rebase registry.example.com/team/app:1.4 --candidate registry.example.com/team/app:1.5
```

Krino scans both and reports:

- How many problems the switch clears
- How many it introduces
- How many it leaves in place
- Which packages moved

It judges the switch on the urgent piles, not on totals, so trading one
act-now problem for twenty minor ones is not called progress.

Then let Krino prepare the change:

```
krino autofix registry.example.com/team/app:1.4 \
    --candidate registry.example.com/team/app:1.5 \
    --containerfile Containerfile --write ./proposal
```

That builds and tests the candidate, then writes the updated Containerfile, a
commit message and a pull request description into `./proposal`. To open the
pull request directly:

```
export GITHUB_TOKEN=…   # needs contents:write and pull_requests:write
krino autofix registry.example.com/team/app:1.4 \
    --candidate registry.example.com/team/app:1.5 \
    --containerfile Containerfile --github acme/payments --dry-run
```

- **`--dry-run`** shows the whole plan and opens nothing. Remove it to open
  the pull request.
- **`--draft`** opens it as a draft.
- **`--base-branch`** chooses the target branch.

Krino **cannot merge, approve or force-push**. A person always reviews and
merges. The new base is pinned by digest, and the description includes the
exact previous digest, so rolling back means redeploying a known image.

If the candidate could not be tested, Krino refuses to propose it. `--no-proof`
overrides that, and the pull request then leads with a warning that nothing
was tested. `--require-clean-verify` goes the other way: it refuses unless the
test passed with no warnings.

## 8. Keep results current without rescanning

An image's contents do not change until someone pushes a new one. The
vulnerability data changes constantly. So instead of rescanning every night,
store each image's contents once and re-check them whenever the data moves:

```
krino scan registry.example.com/team/app:1.4 --store /var/lib/krino/inventories
```

Do that once per image, and again for each new push. Then run this every hour:

```
krino reeval --store /var/lib/krino/inventories
```

It only does work when the vulnerability data actually changed, and only for
the images that change could affect. It reports what changed:

| Change | Meaning |
|---|---|
| **now_exploited** | A problem you already had is now being exploited. Act on this first |
| **escalated** | Its predicted chance of exploitation jumped |
| **appeared** | A new problem was published for something you run |
| **fix_available** | A fix now exists where there was none |
| **fix_changed** | The fixed version moved, so an open proposal may be aiming at the wrong one |
| **severity_changed**, **vex_changed** | Re-rated, or a vendor statement arrived |
| **resolved** | The problem no longer applies |

Add `--fail-on-urgent` to exit with an error when something became exploited
or much more likely to be, which makes it easy to alert on from cron:

```
0 * * * *  krino reeval --store /var/lib/krino/inventories --fail-on-urgent || notify-security-team
```

`--dry-run` reports changes without updating the stored results.

## 9. Check you are keeping pace

Save a bundle on a regular schedule, then compare them:

```
krino absorb scan-september.json scan-october.json scan-november.json
```

Krino reports problems resolved against problems created. Above 1.0, the
backlog is shrinking; below 1.0 it is growing, and Krino says how soon it will
double at that rate. Problems that disappeared because a vendor said they do
not apply are counted separately, so silencing never looks like fixing.

## 10. Ask an AI assistant about your results

```
krino explain --bundle app.json --question "What should I fix first, and why?"
```

This prints your results in a form an AI assistant can answer from, together
with instructions that keep it to the facts in your results. Krino sends
nothing anywhere itself: give the output to whichever assistant your
organization allows. Use `--about CVE-2021-44228` to focus on one problem.

## 11. Working offline

Download the vulnerability archives on a connected machine, carry them in, and
point Krino at them:

```
# on a connected machine: one archive per ecosystem you need
curl -o Debian.zip https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip
curl -o Alpine.zip https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip

# on the disconnected machine
krino scan registry.internal/team/app:1.4 --db ./osv --offline \
    --kev ./known_exploited_vulnerabilities.json --epss ./epss_scores-current.csv.gz
```

- The archive names are the ecosystem names, with spaces turned into
  hyphens: `Debian`, `Ubuntu`, `Alpine`, `npm`, `PyPI`, `Go`, `Red-Hat`,
  `Rocky-Linux`, `AlmaLinux`, `SUSE` and `openSUSE` (download `Red%20Hat`
  as `Red-Hat.zip`).
- Red Hat images also need Red Hat's repository map beside the archives,
  which is how Krino tells RHEL packages from OpenShift's:
  `curl -o redhat-repository-to-cpe.json https://security.access.redhat.com/data/metrics/repository-to-cpe.json`.
  Rocky and AlmaLinux images use the Red Hat archive too.
- Debian images are matched against Debian's own security tracker, which
  is converted when downloaded: copy `Debian-tracker.zip` from the
  advisory directory of a machine that has scanned a Debian image online.
  Without it Krino falls back to `Debian.zip`, which runs a little behind.
- Files ending `.index.json.gz` are lists Krino makes for itself, of which
  records in an archive speak about which package. They need not be
  carried: Krino makes them again in a few seconds on the first scan.
- Amazon Linux, Oracle Linux and Fedora data is converted when downloaded,
  so carry the converted files rather than downloading by hand: copy
  `Amazon-Linux-2023.updateinfo.json.gz`, `Oracle-Linux-9.updateinfo.json.gz`,
  `Fedora-43.updateinfo.json.gz` (and so on, one per release you scan) from
  the advisory directory of a machine that has scanned an image of that
  release online.
- For Red Hat's unfixed vulnerabilities, copy `redhat-vex.json.gz` from the
  advisory directory of a machine that has run an online scan of a Red
  Hat-family image (`~/.cache/krino/db`). Without it an offline scan of such
  an image reports a gap.
- Attack data (CISA KEV, EPSS and the EU's list of exploited
  vulnerabilities) is kept in `attack-data` under the advisory directory
  each time an online scan reads it. An `--offline` scan uses that copy, for
  up to 30 days, and the report says how old it is. Copy the directory
  along with the rest.
- `--kev`, `--epss` and `--euvd` take local files as well as web addresses.
  Pass `""` to skip one; ranking is weaker without them, and the report
  says so.
- An `--offline` scan cannot tell how old its data is, so
  `triage --fail-on-stale` cannot check it.

## 12. When something goes wrong

| You see | What it means | What to do |
|---|---|---|
| *no package database was found in this image* | A scratch or distroless image, or a format Krino does not read | Nothing to scan. Add `--allow-gaps` if your gate should pass |
| *rpm packages from … were inventoried but not checked* | An rpm distribution without an advisory feed in Krino (Photon, openEuler) | The packages were listed but not checked; treat the image as unchecked |
| *does not record which Red Hat repositories its rpm packages came from* | A RHEL-based image built without Red Hat's build metadata (`/root/buildinfo`) | It was matched against core RHEL only; packages from other Red Hat products were not checked against their own advisories |
| *Red Hat's VEX data was not available* | An offline scan without `redhat-vex.json.gz`, or the download failed | Flaws Red Hat has not fixed were not checked; see section 11, or pass `--redhat-unfixed=false` to skip this check deliberately |
| *Fedora does not record CVEs for every update* | Any Fedora image | Fedora fixes many flaws with plain version upgrades that name no CVE; treat a clean result as a lower bound |
| *CentOS … has no security advisory feed of its own* | CentOS Stream (and OKD images, which are built on it) | It was matched against RHEL's advisories; treat the results as approximate |
| *the rpm database … could not be fully read* | A damaged or unusual rpm database | Some packages may be missing; report it, with the image |
| *not passing the gate: part of the inventory could not be read* | A gap failed `--fail-on` | Fix the gap, or add `--allow-gaps` deliberately |
| *vulnerability data incomplete … never synced* | A data source the scan needed failed to download | Check network access to that host and scan again |
| *podman is not available here* | `verify` needs Podman | Install Podman |
| *podman is running rootful* | Podman is running as root | Run as an unprivileged user, or ask an administrator about `--allow-rootful-podman` |
| *contains characters its format does not allow* | The image's package data is malformed or hostile | Treat the image as suspect; Krino will not build from it |
| *accepts the risk with no expiry* | A ledger acceptance has no `until` | Add an expiry date |
| *records no vulnerability-data state* | The bundle came from an `--offline` scan | Freshness cannot be checked for it |
| An authentication error from the registry | Credentials missing or wrong | See section 3; the first line of output lists what Krino tried |

## 12b. Scan registries and gate deployments

Scan what is in your registries before it runs, and have Kubernetes refuse
(or warn about) images that fail:

```
krino integrate add registry quay --endpoint quay.io/acme --set username='acme+krino' \
    --set repositories='payments/*' --secret-stdin password
krino scan --registry quay --store ./store        # new digests only; prints each image's verdict
kubectl apply -k deploy/admission                 # the webhook, by a cluster administrator
```

- An image Krino has not scanned is refused when enforcing: unknown is not
  clean.
- The webhook starts in audit mode (admitted, with a warning `kubectl`
  prints); `--enforce` refuses.
- `krino.dev/break-glass: "<reason>"` requires membership in the configured
  emergency group. Overrides are disabled by default.
- It needs no Kubernetes permission.

Details, the policy flags and what each registry needs: [admission.md](admission.md).

## 13. Scan a whole cluster

Add the cluster once, have an administrator apply the read-only grant Krino
prints, check it, then scan everything running:

```
krino integrate add openshift prod --endpoint https://api.prod.example.com:6443 \
    --set ca_file=prod-ca.pem --secret-stdin token
krino integrate grant prod > krino-grant.yaml     # an administrator reviews and applies this
krino integrate check prod                        # ready, NOT READY or OVER-PRIVILEGED
krino scan --cluster prod                         # writes cluster-prod.json and cluster-prod.objects.json
krino plan --bundle cluster-prod.json --k8s cluster-prod.objects.json
```

Kinds: `kubernetes` (any distribution), `openshift`, `rancher`, `eks`, `aks`,
`gke`, `nutanix`, `vsphere`, and `registry` for private registries.
`krino integrate kinds` lists what each needs.

- Krino never grants itself access. The grant is read-only and excludes
  Secrets; RBAC read for blast radius is the opt-in `--include-rbac`.
- `check` asks the API server what the credential may do. It refuses to
  scan when something required is missing, and flags anything a scanner
  should not hold.
- Secrets are stored as `env:` or `file:` references, never in the
  integrations file.
- `scan --cluster` scans each distinct image once, by the digest the node
  actually pulled, and names the pods running it.

The per-platform setup (authentication method, the exact grant, revocation)
is in [integrations.md](integrations.md).

## 14. Not available yet

These are designed but not built. Do not look for them yet:

- **Watching running systems.** There is no runtime agent yet, so reachability
  is always `unobserved` and exposure is unknown.
- **Scanning running containers, virtual machines and Windows**
- **The Kubernetes operator.** The manifests in `deploy/` define what access
  it will have, but it does not run yet. Two things do: scanning a cluster
  from outside it (section 13), and the admission webhook
  (`deploy/admission`, section 12b), whose image you build from the
  `Containerfile` until one is published.
- **A web dashboard.** `docs/ui-mockup.html` shows the planned design.

See [roadmap.md](roadmap.md).

## Command reference

| Command | Use it to | Common options |
|---|---|---|
| `krino scan IMAGE` | Check an image | `--output FILE`, `--fail-on act_now`, `--format`, `--store DIR`, `--allow-gaps`, `--signed-by`, `--redhat-unfixed=false` |
| `krino scan --registry NAME --store DIR` | Scan a registry's new image digests and show verdicts | `--enforce`, `--fail-on deny`, `--every 1h`, `--rescan`, `--format json` |
| `krino admit --store DIR --tls-cert F --tls-key F` | Run the admission webhook | `--enforce`, `--block-on`, `--unscanned`, `--max-age`, `--exempt-namespace` |
| `krino scan --cluster NAME` | Scan every image running in a cluster | `--output`, `--objects`, `--skip-namespace`, `--max-images`, `--offline` |
| `krino integrate add KIND NAME` | Add a cluster or registry | `--endpoint`, `--set k=v`, `--secret role=env:VAR\|file:PATH`, `--secret-stdin role` |
| `krino integrate grant NAME` | Print the read-only grant for an administrator | `--include-rbac`, `--principal` |
| `krino integrate check NAME` | Prove the connection and its permissions | `--format json` |
| `krino integrate list` / `remove NAME` / `kinds` | Manage integrations | `--file` |
| `krino plan --bundle FILE` | Get the plan of attack | `--mission`, `--k8s FILE`, `--import REPORT`, `--vex FILE`, `--format markdown`, `--fail-on act` |
| `krino brief --bundle FILE --finding ID` | Understand one finding in full | `--k8s FILE`, `--format json` |
| `krino provenance IMAGE` | Check an image's signatures and provenance | `--signed-by`, `--signed-by-issuer`, `--signing-key` |
| `krino triage --bundle FILE` | Re-read a saved result, or gate on it | `--fail-on`, `--fail-on-stale`, `--format`, `--allow-gaps` |
| `krino urgent --bundle FILE` | See the fast lane | `--ledger FILE`, `--fail-on-breach`, `--format json` |
| `krino verify --bundle FILE --finding ID` | Test one fix | `--dry-run`, `--smoke-test`, `--containerfile`, `--network` |
| `krino rebase IMAGE --candidate IMAGE` | Compare a new base image | `--list-tags` |
| `krino autofix IMAGE --candidate IMAGE --containerfile PATH` | Prepare or open a tested pull request | `--write DIR`, `--github owner/repo`, `--dry-run`, `--draft` |
| `krino reeval --store DIR` | Re-check stored images against new data | `--fail-on-urgent`, `--dry-run` |
| `krino absorb FILE FILE …` | See whether you are keeping pace | `--format json` |
| `krino feeds --bundle FILE` | See how fresh a result's data was | `--due` |
| `krino explain --bundle FILE` | Prepare results for an AI assistant | `--question`, `--about` |
| `krino validate --bundle FILE` | Check a bundle is well formed | |
| `krino version` | Print the version | |

Every command explains its own options with `--help`, for example
`krino verify --help`. Every command exits with status 0 on success and 1 on
an error or a failed gate.
