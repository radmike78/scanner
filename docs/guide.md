# Krino user guide

This guide is for the people who run Krino: developers, platform engineers and
security engineers. It covers what to run, when, and how to read the results.
Everything in it works today. Features that are designed but not built are
listed at the end, so you know what not to look for.

New to Krino? Start with [Krino in plain English](overview.md), a short overview of what it is for.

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

For each fix, Krino can build a copy of your image with the fix applied, run
it in a sealed sandbox, and tell you whether your application still works.
Then it can open a pull request with that evidence attached.

A typical routine:

1. **Every build:** scan in CI and fail the build if anything needs action now.
2. **Every day:** check the fast lane — the few problems with a deadline.
3. **Before you take a fix:** test it with `verify`.
4. **When a new base image comes out:** compare with `rebase`, then let `autofix` propose the change.
5. **Every hour:** let `reeval` re-check stored results against new vulnerability data.
6. **Every month:** check with `absorb` whether you are fixing problems faster than they arrive.

## Before you start

**You need:**

- **Go 1.27 or later**, to build Krino. No binaries are published yet.
- **Network access** to your image registry and to the vulnerability data
  host, `osv-vulnerabilities.storage.googleapis.com`. Offline use is covered
  below.
- **Podman, running rootless**, but only for testing fixes (`verify` and
  `autofix`). Scanning needs no container engine at all.

**Build it** from a checkout of the repository:

```
go build -o krino ./cmd/krino
sudo mv krino /usr/local/bin/      # or anywhere on your PATH
krino version
```

**What Krino can read inside an image today:**

- Operating system packages on **Debian, Ubuntu and Alpine** images
- **npm** packages, from lockfiles
- **Python** packages

It cannot yet read **rpm** packages, which means Red Hat, UBI, Rocky and Alma
images. When it meets one, it says so instead of reporting the image as
clean.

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
example: *"this image uses an rpm database, which this collector cannot read
yet"*. That is a gap, not a clean result. Treat an image with gaps as **not
fully checked**.

### Output formats

| Flag | Use it for |
|---|---|
| `--format text` | People (the default) |
| `--format json` | Other tools and scripts |
| `--format sarif` | GitHub code scanning and other SARIF viewers |

## 2. Private registries

Krino uses the first credentials it finds, in this order, and prints the
order it tried:

1. Flags: `--username` with `--password-stdin`, or `--token`
2. A Kubernetes pull secret: `--pull-secret regcred.yaml` (the Secret as YAML
   or JSON, or a bare `.dockerconfigjson`)
3. A credentials file: `--auth-file auth.json`
4. Podman's login (`podman login` stores it), then Docker's
5. No credentials, for public images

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

## 3. Gate your CI pipeline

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

## 4. Work the fast lane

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

## 5. Test a fix before you take it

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
| **pass** | It built, the fix is in, it started cleanly | Take the fix |
| **pass_with_warnings** | It works, but printed something worth reading (often a deprecation) | Read the warnings, then take the fix |
| **incompatible** | It broke, and the cause points at the fix | Read the symptoms; plan code changes or a different version |
| **failed** | It broke, for a reason Krino cannot tie to the fix | Read the logs |
| **inconclusive** | The test could not complete (no Podman, no network, rootful Podman) | Fix the environment and run it again; this says nothing about the fix |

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

## 6. Move to a new base image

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

## 7. Keep results current without rescanning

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

## 8. Check you are keeping pace

Save a bundle on a regular schedule, then compare them:

```
krino absorb scan-september.json scan-october.json scan-november.json
```

Krino reports problems resolved against problems created. Above 1.0, the
backlog is shrinking; below 1.0 it is growing, and Krino says how soon it will
double at that rate. Problems that disappeared because a vendor said they do
not apply are counted separately, so silencing never looks like fixing.

## 9. Ask an AI assistant about your results

```
krino explain --bundle app.json --question "What should I fix first, and why?"
```

This prints your results in a form an AI assistant can answer from, together
with instructions that keep it to the facts in your results. Krino sends
nothing anywhere itself: give the output to whichever assistant your
organization allows. Use `--about CVE-2021-44228` to focus on one problem.

## 10. Working offline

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

- The archive names are the ecosystem names: `Debian`, `Ubuntu`, `Alpine`,
  `npm` and `PyPI`.
- `--kev` and `--epss` take local files as well as web addresses. Pass `""`
  to skip either one; ranking is weaker without them, and the report says so.
- An `--offline` scan cannot tell how old its data is, so
  `triage --fail-on-stale` cannot check it.

## 11. When something goes wrong

| You see | What it means | What to do |
|---|---|---|
| *no package database was found in this image* | A scratch or distroless image, or a format Krino does not read | Nothing to scan. Add `--allow-gaps` if your gate should pass |
| *this image uses an rpm database* | A Red Hat, UBI, Rocky or Alma image | Not supported yet; the image has not been checked |
| *not passing the gate: part of the inventory could not be read* | A gap failed `--fail-on` | Fix the gap, or add `--allow-gaps` deliberately |
| *vulnerability data incomplete … never synced* | A data source the scan needed failed to download | Check network access to that host and scan again |
| *podman is not available here* | `verify` needs Podman | Install Podman |
| *podman is running rootful* | Podman is running as root | Run as an unprivileged user, or ask an administrator about `--allow-rootful-podman` |
| *contains characters its format does not allow* | The image's package data is malformed or hostile | Treat the image as suspect; Krino will not build from it |
| *accepts the risk with no expiry* | A ledger acceptance has no `until` | Add an expiry date |
| *records no vulnerability-data state* | The bundle came from an `--offline` scan | Freshness cannot be checked for it |
| An authentication error from the registry | Credentials missing or wrong | See section 2; the first line of output lists what Krino tried |

## 12. Not available yet

These are designed but not built. Do not look for them yet:

- **Watching running systems.** There is no runtime agent yet, so reachability
  is always `unobserved` and exposure is unknown.
- **Scanning running containers, virtual machines and Windows**
- **rpm-based images:** Red Hat, UBI, Rocky, Alma
- **Installing on Kubernetes or OpenShift.** The manifests in `deploy/` define
  what access it will have, but the operator does not run yet.
- **A web dashboard.** `docs/ui-mockup.html` shows the planned design.

See [roadmap.md](roadmap.md).

## Command reference

| Command | Use it to | Common options |
|---|---|---|
| `krino scan IMAGE` | Check an image | `--output FILE`, `--fail-on act_now`, `--format`, `--store DIR`, `--allow-gaps` |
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
