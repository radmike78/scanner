# Prioritization

Source: [`pkg/prioritize`](../pkg/prioritize/prioritize.go).

CVSS-based prioritization requires addressing roughly 57% of all vulnerabilities
while correctly identifying only about 20% of those actually exploited — against
fewer than 10% ever being exploited at all. SLAs like "patch all criticals in 30
days" ignore asset criticality, exploit availability and compensating controls,
and vulnerability teams have lost internal trust because of them.

So CVSS is recorded, reported, and used only as an impact weight.

## The score

Four weighted factors, each 0..1, combined into 0..100:

| Factor | Weight | 1.0 means | 0.15–0.2 means |
| --- | --- | --- | --- |
| exploit | 0.35 | in CISA KEV | no EPSS data at all |
| reachability | 0.25 | running code serves a listening socket | watched long enough to prove it never loads |
| exposure | 0.20 | reachable from outside the cluster | no reachable port |
| impact | 0.20 | CVSS 10 / critical | vendor severity none |

EPSS values cluster near zero, so a linear mapping would flatten everything into
noise. The transform is `log10(1 + 99·EPSS) / 2`, which keeps the interesting
range spread out: 0.01 → 0.34, 0.1 → 0.50, 0.5 → 0.85.

A blast-radius multiplier (default 1.15) applies when the asset, *or anything
derived from it*, runs privileged or shares a host namespace.

Buckets: **act_now** ≥ 70, **schedule** ≥ 40, **monitor** below that, plus
**suppressed**. All thresholds and weights live in `Policy`, which is JSON, so a
platform team can version and review it like any other policy.

## The rule that is easy to get backwards

`unobserved` scores **0.5**, above `installed_only` at 0.15. An asset no agent
watches is an unknown, not a safe one. If missing coverage scored as low as
proven-unused, the tool would quietly reward not deploying the agent, and every
blind spot would look like good news. There is a test for this.

## Overrides

Applied after the arithmetic, each one explaining itself in the finding's
`Reason`:

- **KEV and not proven unused → act_now**, regardless of score.
- **NVD-only match on a vendor-managed package → demoted**, with the backport
  caveat.
- **Unexplained engine disagreement → demoted**, flagged for adjudication.
- **Urgent with no fix → assess mitigation now.** A vendor deferral,
  refusal or missing fix cannot reduce an existing `act_now` decision.
  Internet-exposed findings at the default fast-lane EPSS threshold
  retain their original bucket and the separate fast-lane clock.
- **Other unfixed, installed-only findings → monitor** when reached by
  the existing policy. Reassess on changes in use, feeds or exposure.

## Showing the work

Every score carries its `Factors` (name, value, weight, note) and a `Reason`
list rendered verbatim to users, in the terminal, in SARIF properties, and in
the assistant's context. A number a platform team cannot audit is a number they
will stop trusting, and a scanner they do not trust gets muted — which is worse
than no scanner, because it looks like coverage.

## What this does not do

It does not model asset criticality (is this the payments service or a scratch
namespace?), and it does not model compensating controls. Both are real inputs
to a real risk decision and both need organisational data that does not exist in
a scan. They belong in the layer that holds ownership and environment metadata.
