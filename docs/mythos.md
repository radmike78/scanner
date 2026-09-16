# Mythos readiness: what this implements, and what is left

In April 2026 a frontier model autonomously found thousands of unknown
vulnerabilities across every major operating system and browser — including a
17-year-old unauthenticated RCE in FreeBSD's NFS server — and built working
exploits for them unaided. Mean time-to-exploit has fallen from roughly 2.3
years in 2018 to about 20 hours. Meanwhile 45.4% of enterprise vulnerabilities
are still unpatched after twelve months.

The consequence is not that there are more findings. It is that **the backlog
stops being a queue and becomes a level**, set by the difference between two
rates: how fast findings arrive, and how fast an organisation can absorb them.
Nothing done inside the queue changes a rate.

CSA's VulnOps guidance names the response: instrument the ratio, replace ticket
queues with automated rebuild for the high-volume tail, gate on evidence rather
than schedule, reduce attack surface, and contain what you cannot patch. This
document maps that onto what exists here.

## Implemented

### Absorption rate — [`pkg/absorb`](../pkg/absorb)

```
krino absorb scan-july.json scan-august.json scan-september.json
```

Findings resolved ÷ findings created over a rolling window. Above 1.0 the
backlog drains; below it, debt accumulates at a speed somebody else sets. Four
details make it honest rather than decorative:

- **Silencing is not resolving.** A finding that left the active set because it
  was suppressed is counted separately. Folding those into "resolved" is the
  easiest way to make this metric flatter than the truth.
- **The urgent lane is tracked separately**, because a programme can absorb
  routine findings while falling behind on the ones that matter, and the
  aggregate hides it.
- **A quiet window has no rate**, rather than an infinite one.
- **A growing backlog is expressed as a date** — "at this rate the backlog
  doubles in 34 days" — because a ratio below 1.0 is an abstraction and a
  deadline is not.

Per-team rates are available too: one team underwater is invisible in a healthy
total.

### Rebuild impact — [`pkg/rebase`](../pkg/rebase)

```
krino rebase app:1.4 --candidate app:1.5
```

CSA's prescribed default response for a containerised service is an automated
rebuild against a patched base image rather than a human ticket. That default
only works if the effect is known in advance, so this pulls **both** images,
inventories and matches them, and reports the real difference:

```
runtime-deps:8.0.0-bookworm-slim → runtime-deps:8.0-bookworm-slim: worth taking
  — clears 51 finding(s) (0 needing action) and introduces 0

  clears 51 · introduces 0 · carried 36 · packages changed 47, added 0, removed 0
```

It refuses to recommend a rebuild that trades four findings for six, and it
judges on the urgent lane rather than the totals: twenty monitored findings
cleared for one act-now finding introduced is not progress. Package moves are
listed because that is what a reviewer needs to decide whether the application
will still run — and `krino verify` then proves it will.

### The loop — [`pkg/autofix`](../pkg/autofix)

```
krino autofix app:1.4 --candidate app:1.5 --containerfile Containerfile --write ./proposal
```

Quantify what the rebuild clears, build and run the candidate to prove it still
works, and produce a reviewable change with the evidence attached: the rebased
Containerfile, a commit message, and a pull request body carrying the cleared
and introduced findings, the package moves, the verification steps, and the
rollback path. It writes files; it never merges anything.

**The gates fail closed**, because the failure mode of automated remediation is
not that it does nothing — it is that it floods reviewers with unverified
changes, and a queue of unproven pull requests is the same problem as a queue of
unread findings wearing a different hat. So:

- A candidate that was not built and run produces no proposal. `--no-proof` is
  available and legitimate — a laptop with no container engine, an air-gapped
  build host — but the resulting proposal **leads with a warning that nothing
  was demonstrated**, and the commit message says so too.
- A verification that could not complete is reported as *untested rather than
  broken*, and blocks. Conflating "we could not reach the registry" with "this
  upgrade breaks your app" is how a tool teaches people to ignore it.
- A rebuild that clears less than it introduces, or that makes the urgent lane
  worse, is refused.
- Proposals are rate-limited per run. A reviewer who receives thirty
  machine-written pull requests reads none of them.

### Opening the pull request — [`pkg/github`](../pkg/github)

```
krino autofix app:1.4 --candidate app:1.5 --containerfile Containerfile \
  --github acme/payments --dry-run
```

With `--github` the Containerfile is read **from the repository** rather than
from the machine running the scan, and the commit is conditioned on the blob SHA
that was read. If somebody edited that file while the scan was running, the
write fails and says so rather than silently reverting their work.

Opening is idempotent: a second run finds the existing pull request and reports
it instead of filing a duplicate. Unproven proposals are labelled
`krino/unproven` as well as `krino/autofix`, so the distinction survives into a
reviewer's filters rather than living only in the first line of the description.

What it deliberately cannot do: **merge, approve, force-push, or write to a
branch it did not create.** A tool that can merge its own changes is a tool
nobody can safely give a token to, and there is a test asserting no such call is
ever made. `--dry-run` prints the whole plan — branch, file, blob, labels, body
— and stops. GitHub Enterprise works through `--github-api`.

Permission failures name the permission: a 403 says the token needs
`contents:write` and `pull_requests:write` and that the branch must not be
protected against it, rather than relaying "Resource not accessible".

**The new base is pinned by digest**, not by tag. A tag that moves underneath a
reviewed change turns it into an unreviewed one. The rollback section names the
exact previous digest, because reverting should redeploy a known artifact rather
than rebuild and hope.

### The fast lane — [`pkg/urgent`](../pkg/urgent)

```
krino urgent --bundle scan.json --ledger answers.json --fail-on-breach
```

Absorption rate and automated rebuilds raise average throughput. Neither helps
with the case that actually hurts: something in CISA's Known Exploited
Vulnerabilities catalogue, running on a workload with an ingress in front of it.
That does not belong in a queue ordered by score. It belongs in its own lane
with its own clock.

**Entry is narrow on purpose.** A fast lane only works if it is small — the
moment everything is urgent, nothing is, and the lane becomes a second backlog
with better wording. Two ways in:

- **Reported exploitation.** A KEV entry enters the lane. The one exemption is
  positive evidence that the code is never touched: an agent watched the asset
  and never saw the package's files. An *unobserved* asset does not qualify,
  because nobody looked, and nobody looking is not the same as nothing running.
- **Predicted exploitation on something reachable.** EPSS at or above 0.5 **and**
  internet-facing. Either half alone stays in the ordinary queue.

A finding a VEX document already suppressed does not reappear here. The lane is
not the place to relitigate a vendor's "not affected".

**The clock is 24 hours internet-facing, 72 hours otherwise**, and CISA's own
remediation due date wins where it falls sooner — an external obligation is not
something local policy gets to relax. A later CISA date does not extend the
local window.

The clock starts at first sighting, then at the scan that found it, and only
falls through to the current time when neither is recorded. That ordering is
load-bearing: if the clock started when you ran the command, every deadline
would reset each time you looked, and a lane that cannot be breached has no
deadlines at all.

Exposure is inherited the way the asset model already inherits it. A finding on
an image sitting in a registry is clocked against the most exposed thing
deployed from that image, and the containment advice names *that* workload.

**The clock ends in one of three states and never in silence** — fixed,
mitigated, or accepted by a named person with an expiry. Acknowledgement is not
one of them: taking an entry stops it being a surprise, it does not stop the
clock. An acceptance that has run out stops protecting anything and becomes a
breach that still names whoever signed it. The ledger refuses an unsigned
decision and refuses an acceptance with no expiry, because that is a silence
with paperwork attached.

Where the fix cannot land inside the window — which is the common case, honestly
— each entry carries the containment available immediately: narrow the ingress,
or drop the host privilege that turns exploitation into node access.

**An oversubscribed lane is reported, never trimmed.** Past ten entries the lane
says so and keeps all of them, because hiding the overflow is exactly how a fast
lane silently becomes the backlog it was meant to bypass. A lane that size means
either the thresholds are wrong or the estate is, and both are worth knowing.

`--fail-on-breach` exits non-zero, so the lane can be a gate rather than a
report.

### Re-evaluating on feed change — [`pkg/reeval`](../pkg/reeval)

```
krino scan app:1.4 --store ./inventories      # record the inventory once
krino reeval --store ./inventories            # re-match it whenever the data moves
```

The nightly rescan is a habit from a world where advisories arrived weekly. At a
20-hour exploit window it is a 12-hour average delay you chose — and it spends
that delay doing the expensive half of the work, pulling images that have not
changed, to answer a question only the cheap half can answer.

An image's package list does not change between pushes. The advisory data
changes constantly. So the inventory is stored once and re-matched when the data
underneath it moves. A pass costs a match, not a pull, which is what makes
hourly affordable.

**A change is a change in content, not a download.** OSV regenerates its
archives on a schedule, so the zip's bytes differ whether or not any advisory
did. Trigger on that and every poll is a "change", which is the scheduled rescan
wearing a new hat. So the snapshot recorded against a result is a digest of the
advisories actually parsed — identity and modified date — and the archive digest
only decides whether the download was worth re-parsing. On the real feed, a
forced re-download of the Debian archive now reports *no advisory data changed*.

**Only what the change can reach is re-matched.** A move names an ecosystem, and
an inventory is re-matched only if it contains that ecosystem: a Debian archive
moving cannot change the answer for an Alpine image. KEV and EPSS name no
ecosystem, because they speak about every finding, so they reach everything. The
counts are in the summary, so an operator can see the gating working rather than
take it on faith.

**The comparison is per inventory, against the snapshot that inventory was
matched against** — not one estate-wide "before". Records are scanned at
different times and sit on different copies of the data. A single estate-wide
baseline taken from the most recent scan would leave the records scanned longest
ago — the ones most likely to be wrong — unevaluated. An inventory that records
no data source at all is always re-matched, because "matched against
we-do-not-know-what" is not a current answer.

**The same inventory in, so any difference is the data's doing.** A finding that
appears because somebody pushed a new image is a different event with a
different owner; conflating the two is how a change report becomes noise.

Changes are typed, because they go to different people:

| Kind | What it means |
| --- | --- |
| `now_exploited` | A KEV addition. **The finding list is byte-identical and the world is not** — diffing on identity alone misses this entirely, which is the single most important case in the package. |
| `escalated` | EPSS rose by 0.2 or more. Smaller moves are daily model noise, and forwarding noise is how a change feed gets filtered into a folder nobody opens. |
| `appeared` | Not reported by the previous data. Urgent only if it is already in KEV. |
| `fix_available` | There was nothing to do about this and now there is. |
| `fix_changed` | The target version moved, so any open proposal is aiming at the wrong one. |
| `severity_changed`, `vex_changed` | Re-rated, or a vendor statement arrived. |
| `resolved` | Withdrawn, corrected or narrowed — reported, never silently dropped. |

**A failed re-match keeps the previous answer.** Overwriting real findings with
an empty result reads as "everything was fixed", which is the worst thing this
could say. The failure is reported and the stored results are left alone. Same
rule one level up: while a feed scope could not be refreshed, the pass says it is
partial, because a quiet result there is data we do not have rather than data
that says nothing. A scope that was used before and was not checked this time is
reported as failed too — "we stopped fetching it" and "it stopped mattering"
look identical in the data and only one of them is safe.

A **first sync is labelled separately from a change**, so the day the tool is
installed does not look like a wave of fresh advisories. New to us is not new to
the world.

The store is a directory of JSON, one file per asset: inspectable, diffable,
backed up by whatever already backs up the volume, and one fewer service to run
for a feature whose entire value is being cheap enough to run often. A record
that will not parse is a fatal error rather than a skip — an asset that has
quietly stopped being evaluated is the worst failure this package can have.

`--fail-on-urgent` exits non-zero when something became known-exploited or
sharply more likely to be. `--dry-run` reports without advancing the stored
state.

## What is left, in order

1. **Surface reduction as a first-class recommendation.** "Nothing loaded this
   in 30 days — delete it" is the only fix with compounding returns, and the
   runtime evidence to justify it already exists. `pkg/remediate` offers it per
   finding; it should be a campaign across an estate.
2. **Containment signals.** Exposure and privilege data should feed segmentation
   decisions. Containment is not this product, but this product holds the
   inputs, and CSA is explicit that containment matters *more* as discovery
   accelerates, not less.

## The honest caveat

Patching faster is a treadmill, and a faster treadmill is still a treadmill. The
durable half of Mythos readiness is reducing what you carry and containing what
you cannot fix. This tool can make the treadmill much faster and, more usefully,
can tell you which components you could stop carrying — but an organisation
whose deploy frequency is quarterly will not be saved by any scanner, including
this one.
