# The interface

One rule decides everything else: **the landing screen is a fix queue, not a
finding list.** A scanner that opens on 847 rows has already lost — people fix
twelve, the number goes up next week, and by month three nobody opens it. The
screen has to answer "what do I do today", and the finding list has to be
somewhere else, reachable, for the two people who genuinely need it.

There is one thing ahead of the queue, and only one: the small set of findings
that have a deadline rather than a rank.

A rendered mockup of all four screens is in
[ui-mockup.html](ui-mockup.html).

## Screen 0 — The fast lane

Source: [`pkg/urgent`](../pkg/urgent). `krino urgent --bundle FILE`.

Everything in the fix queue is ranked. The handful of things being exploited
right now on something you actually run are not ranked — they are **on a clock**,
and mixing the two loses them. So the lane is its own screen, it opens first,
and each entry shows the time left rather than a score:

```
4 things are being exploited on something you run.

 18h40m   CVE-2023-4863 — libwebp 1.2.0 in checkout        checkout-team
 OVERDUE  · Listed in CISA KEV, and an agent saw this code running.
          · Internet-facing, so the window is the short one.
          due 2026-09-15T22:00Z — internet-facing: 24h from first sighting
          Acknowledged by r.patel 19 hours ago. Taking an entry stops it
          being a surprise. It does not stop the clock.

  2h05m   CVE-2024-21412 — Windows guest fin01                 win-infra
 LEFT     due 2026-09-16T18:00Z — CISA KEV date, sooner than our 24 hours
 · CISA   No sensor inside this guest, so reachability is unobserved. That
          is not an exemption.
```

What the screen has to get right:

- **The clock, not the score, is the number.** A countdown is a different kind
  of object from a rank, and it should look like one.
- **Say which clock applied.** "Internet-facing: 24h from first sighting" or
  "CISA KEV remediation due date" — an argument about the deadline should be
  about policy, not about arithmetic.
- **Three ways out, and silence is not one.** Fixed, mitigated while the fix is
  prepared, or accepted by a named person with an expiry. The buttons are those
  three. A window that simply closes is a breach, shown as one, with the name of
  whoever owns it.
- **Offer the containment.** Inside 24 hours the honest answer is often "we
  cannot ship the fix, but we can remove the reachable path", so each entry
  carries that — framed as cover, with the clock still running underneath.
- **Show the capacity.** The lane is capped, and past the cap it says so and
  keeps every entry. A fast lane that hides its overflow has become the backlog.
- **An empty lane reads as empty**, not as a blank screen: "nothing is both
  known-exploited and reachable" is the good day, and it should look like one.

## Screen 1 — This week's fixes

Findings are not the unit of work. **Remediations are.** Hundreds of findings
collapse into a handful of actions, because one base image bump clears dozens of
CVEs across every workload built on it. So the queue is grouped by *the fix*,
and the count of findings is a consequence shown on the card, never the headline:

```
This week: 6 fixes clear 312 findings across 24 workloads.

┌────────────────────────────────────────────────────────────────┐
│ 1  Rebuild on ubi9:9.4-1123                          4 workloads│
│    clears 143 findings · 2 known-exploited · 1 internet-facing  │
│    payments, checkout, ledger, notify        owner: platform    │
│                                              [ Open PR ]        │
└────────────────────────────────────────────────────────────────┘
┌────────────────────────────────────────────────────────────────┐
│ 2  Pin requests ≥ 2.20.0 in payments' entrypoint    1 workload  │
│    clears 1 finding · added at runtime, a rebuild will not fix  │
│    payments                                  owner: payments    │
└────────────────────────────────────────────────────────────────┘
```

Ordering is by the scoring engine, so the top card is genuinely the most urgent
thing, and each card can show *why* on demand rather than by default.

Four counters sit above the queue, and "set aside" is always clickable:

`6 to fix now · 18 scheduled · 74 monitored · 312 set aside`

Every card where the scanner can apply the fix itself carries a **Test this fix**
button. Pressing it writes a Containerfile, builds the candidate with Podman,
runs it unprivileged and reports back — pass, pass-with-warnings, incompatible,
failed, or inconclusive when the test itself could not complete. Where the fix
cannot be exercised that way (a Windows guest update, for instance) the card
says why instead of offering a button that would fail. See
[fix-verification.md](fix-verification.md).

Each card carries its compatibility verdict inline — `Mechanical`, `Review`,
`Breaking`, `Unknown` — with the one sentence that justifies it. That is the
difference between "fixable in 2.17.1" and a change someone is willing to merge
on a Friday. See [remediation.md](remediation.md).

### What the data changed

Source: [`pkg/reeval`](../pkg/reeval). `krino reeval --store DIR`.

The queue is re-matched when the advisory data moves, not on a schedule, so the
screen can answer the question a nightly rescan cannot: *what is different, and
was it us or the world?* It sits above the queue, collapsed by default:

```
What the data changed, 12 minutes ago       4 findings moved · no image re-pulled

  NOW EXPLOITED  CVE-2023-4863 · libwebp 1.2.0 · checkout — added to CISA KEV.
                 Already here and ranked monitor; it just opened a 24h clock.
  ESCALATED      CVE-2024-23897 · EPSS 0.31 → 0.87
  FIX AVAILABLE  CVE-2024-28085 · util-linux — no fix → 2.38.1-5+deb12u1
  RESOLVED       CVE-2024-6387 · openssh — advisory narrowed, no longer covers
                 this build. Reported rather than silently dropped.

  13 stored inventories re-matched; 31 skipped because a Debian change cannot
  reach an Alpine or Windows image. Nothing was pulled from a registry.
```

Three things this has to say and most change feeds do not:

- **`now exploited` is a change even when the finding is identical.** It is the
  most important row on the screen and a diff on finding identity misses it.
- **What was skipped, and why.** Showing the gating is what makes "we re-match
  hourly" credible rather than a claim.
- **Whether the pass was complete.** A feed that could not be refreshed makes
  the answer partial, and a quiet result from data we do not have is not a quiet
  result.

## Screen 2 — Why this, and why not that

Opening a finding shows the reasoning the engine already computed, in its own
words: the weighted factors, the runtime evidence with timestamps and the
observation window, which engines agreed, and the vendor statement if one
exists. Nothing on this screen is generated prose about severity — it is the
`Reason` list, rendered.

The *set aside* ledger is the same screen inverted, and it matters more than it
sounds: every suppressed finding with its justification code, its source
document and who accepted it. That is what turns "we hid 312 things" into
something an auditor can sign off, and it is the reason suppression always cites
a document.

## Screen 3 — Management report

One page, no CVE table:

- **Posture over time.** Act-now count and median time-to-fix, by month. Trend,
  not a snapshot — the only honest way to show whether anything is improving.
- **Exposure.** How many internet-facing workloads carry an act-now finding.
- **Are we keeping pace.** Findings resolved divided by findings created.
  Above 1.0 the backlog drains; below it, debt accumulates at a speed somebody
  else sets. Silencing is counted separately and said to be counted separately —
  folding suppressions into "resolved" is the easiest way to make this number
  flatter than the truth.
- **How the fast lane closed.** Fixed, mitigated, accepted, breached, with the
  median time in the lane. This is the real service level, and a programme can
  absorb routine findings while failing here — the aggregate hides it.
- **Exceptions.** Accepted risks with justification and expiry date, and how
  many expired without review. An expired acceptance is shown as a breach, not
  as an acceptance in need of paperwork. Exceptions that never expire are how
  teams lie to themselves.
- **Coverage and trust.** Agent coverage, the share of assets with no runtime
  observation, vulnerability data freshness, and how much of the estate has been
  re-matched against the data as it stands now rather than as it stood at the
  last scheduled scan. A report whose underlying data was nine days stale says so
  on its face.

## Screen 4 — Compliance report

Same data, different framing: control mapping, evidence per control, the scan
snapshot IDs that make each result reproducible, and the exception ledger as an
appendix. Exportable to PDF, generated on a schedule, and identical whether it
is read in the browser or attached to an audit response.

## The interface is shaped by the estate

The scan decides what the interface talks about. A customer running only
containers on a single host never sees VM or Kubernetes wording; a Linux-only estate is
never shown Windows servicing; a cluster with no VM CRDs gets no VM components
installed and no VM columns. `report.Survey` computes this from the asset graph,
and the wording follows it rather than the product's feature list.

## Design constraints

- **No severity donut.** A pie chart of 847 findings by CVSS is the artifact of
  exactly the prioritization model this tool exists to replace.
- **Counts are never the headline.** "312 findings" is a consequence; "6 fixes"
  is the message.
- **Every number is traceable to a record.** Clicking through to the finding, the
  evidence and the vendor document is always possible, because a number a
  platform team cannot audit is one they will stop trusting.
- **No dead ends.** Every finding a human is shown carries something to do:
  a fix with its risk, a smaller alternative, a mitigation, or an expiring
  exception. "Fixable in 3.0.7-19.el9" is not an instruction.
- **Coverage gaps are shown, not smoothed.** Unobserved assets and stale feeds
  appear next to the results they weaken.
- **Readable on a phone and in a projector.** These screens get shown in
  stand-ups and steering meetings.
- **A deadline is not a rank.** Anything with a clock is shown as a clock, on
  its own surface. The moment the fast lane is sorted in with everything else it
  stops being fast.

A clickable mockup of screens 1, 2 and 3 lives in
[`ui-mockup.html`](ui-mockup.html) and is published at
<https://claude.ai/artifact/RQuF6Xo9z71gxYk6ZoncQD>. Its figures come from the
sample bundles in `testdata/`, so the Linux workload has agent coverage and the
Windows estate does not — which is what makes the "unranked, not cleared"
handling visible rather than theoretical.
