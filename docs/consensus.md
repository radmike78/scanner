# Multi-engine consensus

Source: [`pkg/consensus`](../pkg/consensus/consensus.go).

Scanners disagree, measurably. Independent comparisons find Trivy and Grype
produce non-equivalent CVE sets for the same image, with incomplete overlap; one
practitioner run logged 247 findings from Trivy against 203 from Grype on the
same image, each catching things the other missed. The underlying databases
partially overlap and frequently contradict each other.

## Why the obvious version is wrong

Running N scanners and showing the union directly worsens the volume complaint:
it ships ~20% more findings and calls it a feature. Teams already do this by
hand — Trivy primary, Grype as a second opinion on critical images — and it
increases triage load rather than reducing it.

A comparison UI is worse still. It is a procurement artifact: opened once while
choosing a tool, never again.

## Agreement as the signal

Same capability, inverted into a confidence tier:

| Tier | Meaning | What happens |
| --- | --- | --- |
| `confirmed` | every engine covering that ecosystem reported it | route automatically |
| `majority` | more than one, not all | route, note the gap |
| `resolved` | engines disagreed, cause known | explain, do not escalate |
| `contested` | one engine, cause unknown | **the only tier a human sees as a disagreement** |

Engines are chosen to *fail differently*. Grype and Trivy both match largely on
package identity, so their agreement is weaker evidence than it looks; Clair
resolves RHEL content through repository-to-CPE mapping, and `govulncheck`
resolves Go through symbol reachability. Two engines running the same logic
agreeing is not consensus, it is duplication — `DefaultEngines()` records how
each one matches for exactly this reason.

An engine that does not cover an ecosystem is not a dissenter: `govulncheck`
saying nothing about an rpm is not disagreement, and `EngineProfile.Ecosystems`
encodes that.

## Explaining disagreement

Two columns of CVE IDs are not actionable. These are:

1. **Backport signature.** An NVD-only match on a vendor-managed package that a
   VEX-aware engine stayed silent on. "Grype flagged this via NVD CPE match;
   Trivy did not, because the vendor's CSAF says the package is backport-patched
   with no version bump." Resolved automatically — and since the Red Hat and
   MSRC ingestion already exists for matching, the adjudication logic comes free
   for a large share of real disagreements.
2. **Feed lag.** Most gaps are timing, not substance: one database got the
   advisory first. If the reporting engine's feed picked it up inside
   `LagWindow` (7 days), the quiet engines are behind, not disagreeing. Humans
   should never be shown a four-day database lag as a scanner conflict.
3. **Vendor already answered.** A `not_affected` VEX statement means the
   reporting engine is over-flagging.

Anything left is `contested`, says which engines reported and which stayed
silent, and is demoted in scoring until adjudicated rather than ranked as
confirmed.

## Merging records

The best-sourced record wins the base — a vendor advisory knows things a CPE
match cannot — and everything else is unioned onto it: fixed version, fix state,
VEX, the higher severity, the higher EPSS and CVSS, KEV from either. Engines
enrich differently, and dropping one engine's fix version would make the merged
view worse than either input.

## Costs to price in

You inherit every wrapped engine's bugs, database cadence and breaking changes;
scan time roughly doubles; and normalizing package identity across tools that
disagree about what a package even is (PURL vs CPE vs distro name) is more work
than comparing CVE IDs.

## Positioning

"We run several scanners" is easy to copy and reads as an aggregation play,
which puts this next to DefectDojo and Nucleus. "We tell you which findings are
real and show the reasoning" is the defensible version — and it is the same
code. A continuously updated public benchmark of scanner disagreement across
common base images would be the cheapest credibility this project could buy.
