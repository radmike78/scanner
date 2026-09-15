# The interface

One rule decides everything else: **the landing screen is a fix queue, not a
finding list.** A scanner that opens on 847 rows has already lost — people fix
twelve, the number goes up next week, and by month three nobody opens it. The
screen has to answer "what do I do today", and the finding list has to be
somewhere else, reachable, for the two people who genuinely need it.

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
- **Exceptions.** Accepted risks with justification and expiry date, and how
  many expired without review. Exceptions that never expire are how teams lie to
  themselves.
- **Coverage and trust.** Agent coverage, the share of assets with no runtime
  observation, and vulnerability data freshness. A report whose underlying data
  was nine days stale says so on its face.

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

A clickable mockup of screens 1, 2 and 3 lives in
[`ui-mockup.html`](ui-mockup.html) and is published at
<https://claude.ai/artifact/RQuF6Xo9z71gxYk6ZoncQD>. Its figures come from the
sample bundles in `testdata/`, so the Linux workload has agent coverage and the
Windows estate does not — which is what makes the "unranked, not cleared"
handling visible rather than theoretical.
