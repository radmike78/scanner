# Vulnerability data and VEX

## Feeds, in priority order

| Source | Used for | Notes |
| --- | --- | --- |
| Red Hat CSAF/VEX | RHEL, UBI, OpenShift | Publishes `not_affected`, `fixed`, `fix_deferred` per CVE. Directly solves backport blindness on the platforms this tool targets. |
| MSRC CVRF/CSAF | Windows, Windows Server | KB-to-CVE-to-build mapping and supersedence. |
| OSV.dev | language ecosystems | Primary aggregator, GHSA-derived, offline archives available. |
| Distro advisories | Alpine secdb, Debian/Ubuntu OVAL, SUSE, Amazon ALAS, Wolfi/Chainguard | Vendors know their own backports. |
| `govulncheck` vulndb | Go | Symbol-level reachability — real reachability, not heuristic. |
| CISA KEV, EPSS | prioritization only | Never detection inputs. |
| OSSF malicious-packages | supply chain | A genuine gap in Trivy and Grype. |
| EOL/support data | unsupported components | An unsupported runtime is a finding in its own right. |
| NVD/CPE | fallback only | Enrichment backlog makes it unreliable as a primary source. |

The feed that produced a match is recorded on every finding, and it changes how
the finding is ranked: an NVD-only match on an OS-vendor package is demoted with
an explicit caveat, because that is the shape of the classic false positive.

## Backport blindness

A distro backports a security fix into an old version without bumping it. A CPE
matcher sees the old version and reports the CVE. The vendor's own advisory says
otherwise. Teams then spend engineering effort upgrading components purely to
quiet the scanner — vendors have filed change requests whose entire purpose was
appeasing a matcher rather than fixing a defect.

Three mitigations, all implemented:

1. Prefer vendor feeds; record source package name and version so distro
   advisories can be matched properly rather than binary names against CPEs.
2. Demote NVD-only matches on vendor-managed package types, with the reason
   printed ([`prioritize`](../pkg/prioritize/prioritize.go)).
3. Use engine disagreement as a signal: when a VEX-aware engine stays silent on
   an NVD-only match, that is the signature of a backport, and the disagreement
   is resolved automatically rather than shown to a human
   ([`consensus`](../pkg/consensus/consensus.go)).

## VEX is a day-one feature

Both Grype and Trivy support VEX, and Docker ships attestations. Consuming VEX
plus a real `fix_state` vocabulary is what makes "this is silenced, here is the
machine-readable justification" defensible.

`FixState` deliberately keeps five states apart: `fixed`, `not_fixed`,
`wont_fix`, `fix_deferred`, `under_analysis`. Collapsing "won't fix" together
with "still under vendor analysis" is a documented complaint about existing
tooling — teams want the first hidden and the second visible.

Suppression rules:

- Only a vendor statement suppresses (`not_affected`, `fixed`), and the
  suppression always carries the justification code and the source document.
- Suppressed findings stay in the output — in SARIF as a `suppressions` record,
  in the terminal report under "Set aside" — because an invisible decision is an
  unauditable one.
- Everything else is *demoted*, never hidden. A `wont_fix` package that nothing
  loads becomes `monitor` with an explanation, not silence.

## Offline

A local cached vulnerability database is a requirement, not an optimisation:
air-gapped clusters are common in exactly the regulated environments that run
OpenShift Virtualization, and scan latency in CI matters.
