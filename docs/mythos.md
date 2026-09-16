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

## What is left, in order

1. **The 24-hour lane.** KEV entries and internet-facing workloads need their
   own path with its own clock, separate from the ordinary queue. The data is
   there (`pkg/threat`, exposure in the asset model); the escalation is not.
2. **Re-evaluate on feed change, not on a cron.** Store SBOMs by layer digest
   and re-match when advisories move. At a 20-hour exploit window, a nightly
   rescan is a 12-hour average delay you chose.
3. **Surface reduction as a first-class recommendation.** "Nothing loaded this
   in 30 days — delete it" is the only fix with compounding returns, and the
   runtime evidence to justify it already exists. `pkg/remediate` offers it per
   finding; it should be a campaign across an estate.
4. **Containment signals.** Exposure and privilege data should feed segmentation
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
