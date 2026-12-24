# Vulnerability data and VEX

Update cadence, staleness budgets and the freshness model live in
[feeds.md](feeds.md). This document covers what the sources are and how they are
weighed.

## Feeds, in priority order

| Source | Used for | Notes |
| --- | --- | --- |
| Red Hat CSAF/VEX | RHEL, UBI, OpenShift | Publishes `not_affected`, `fixed`, `fix_deferred` per CVE. Directly solves backport blindness on the platforms this tool targets. |
| MSRC CVRF/CSAF | Windows, Windows Server | KB-to-CVE-to-build mapping and supersedence. |
| Debian security tracker | Debian | The Debian security team's own record of which package is affected in which release, including the ones it has decided are not. Read directly. See below. |
| OSV.dev | language ecosystems | Primary aggregator, GHSA-derived, offline archives available. |
| Distro advisories | Alpine secdb, Debian/Ubuntu OVAL, SUSE, Amazon ALAS, Wolfi/Chainguard | Vendors know their own backports. |
| `govulncheck` vulndb | Go | Symbol-level reachability — real reachability, not heuristic. |
| CISA KEV, EPSS | prioritization only | Never detection inputs. |
| EU Vulnerability Database (ENISA) | prioritization only | The vulnerabilities it marks as exploited, with their EUVD numbers. Counts as CISA's list does. See below. |
| OSSF malicious-packages | supply chain | A genuine gap in Trivy and Grype. |
| EOL/support data | unsupported components | An unsupported runtime is a finding in its own right. |
| NVD/CPE | fallback only | Enrichment backlog makes it unreliable as a primary source. |

The feed that produced a match is recorded on every finding, and it changes how
the finding is ranked: an NVD-only match on an OS-vendor package is demoted with
an explicit caveat, because that is the shape of the classic false positive.

## Debian: the tracker, not a copy of it

Krino used to read Debian's data from OSV's republished copy. The
[benchmark](benchmark.md) measured that copy against the tracker on the
same day. The copy still listed CVEs the tracker had since marked as not
affecting a package, and did not yet have the newest ones. Trivy and Grype
read the tracker itself, and so now does Krino.

- For the Debian releases the tracker answers for, the tracker is the only
  source. What it marks as not affecting a release is not reported. What it
  marks "undetermined" is not reported either: that is Debian saying it
  does not know.
- For a release the tracker has stopped answering for, such as one that
  has reached its end of life, Krino still reads the OSV archive, so an
  old release is never read as clean because the tracker is silent.
- An online scan of a Debian image contacts
  `security-tracker.debian.org`. Offline, carry `Debian-tracker.zip`
  from the advisory directory of a machine that has scanned a Debian image
  online. Without it, Krino uses `Debian.zip` as before.

## Reading only what an image needs

An advisory archive holds every advisory an ecosystem has ever had, and an
image has a few dozen packages. Krino used to read the whole archive on
every scan, which was most of the time a scan took.

It now reads an archive whole once, when the archive is new, and writes
down which records speak about which package, in a file beside it ending
`.index.json.gz`. After that a scan reads that list and only the records
for the packages it meets.

- The list is tied to its archive by the archive's SHA-256, worked out
  from the archive's bytes on every scan. A list for another archive, or a
  damaged one, is not used. It is made again.
- The list can be deleted at any time. It costs a few seconds to make.
- If the directory cannot be written to, scans still work, at the old
  speed.
- A record that is needed and cannot be read stops the scan. It is never
  reported as a clean result.

## Rules that came from the vendors' own answers

The [benchmark](benchmark.md) checks Krino against what each vendor says
about its own images. Each rule here is a place where Krino disagreed
with a vendor, and the vendor was right.

- **A withdrawn advisory says nothing.** Publishers keep a record they
  have taken back, marked as withdrawn, so that those who saw it can
  tell. Canonical withdraws one when it finds a release is not affected
  after all. Krino used to report them: 26 on a current Ubuntu 22.04
  image, each one something Canonical says is not a problem.
- **For Red Hat, the binary package named is the one affected.** Most
  distributions name every package an update ships. Red Hat names the
  binaries a flaw is in and leaves out the rest: its fix for a flaw in
  vim's runtime files names `vim-common` and `vim-enhanced`, not
  `vim-minimal`. Krino used to extend an advisory to every package built
  from the same source, and reported 20 CVEs on `vim-minimal` that Red
  Hat's own definitions say it does not have.
- **SUSE's newest compiler provides the shared runtime.** SUSE ships a
  source for each compiler (`gcc14`, `gcc15`, `gcc16`) and builds
  `libgcc_s1` and `libstdc++6` only from the newest. A fix published for
  `gcc16` is the fix for a `libgcc_s1` built from `gcc14`. Krino used to
  miss those.
- **An Ubuntu notice is not a second finding.** A notice (USN) is one
  text for every release it was issued for, and names CVEs that do not
  apply to the release at hand. Canonical's record for each CVE says
  which do. When one of a notice's CVEs is reported for a package, the
  notice itself is not reported again.
- **One record can be large.** SUSE publishes updates that list every
  package of a service pack; one is 19 MiB. Krino's limit for a single
  record was 16 MiB, and that one record stopped every SUSE scan. The
  limit is now 64 MiB.

## Red Hat: two publications, read together

Red Hat says which packages are affected by a flaw it has not fixed in
two places, and they do not always agree.

- **VEX**, one document per CVE. It names what is affected mostly by
  source package.
- **Its definitions (OVAL)**, one file per RHEL release. They name the
  exact binary packages, and the module stream where one applies.

The difference matters when two builds share a source's name. A flaw in
the Python 3.8 module is listed in VEX against the sources `python-six`,
`python-requests` and others. The definitions name `python38-six` and
`python38-requests`. The `python3-six` on every RHEL 8 system is built
from another source that is also called `python-six`, and reading VEX
alone reports the flaw on it. And a few flaws are in the definitions
before any VEX document exists for them.

Krino reads both, for RHEL and UBI, CentOS, Rocky and AlmaLinux images:

- Where both know a CVE and VEX reached a package only through its
  source's name, the definitions decide: if they do not name that
  package, it is not reported.
- A CVE the definitions list for a package, and VEX does not, is reported
  from the definitions, with Red Hat's resolution for it (affected, fix
  deferred, will not fix, out of support scope).
- A package VEX names itself stands as VEX says. So does anything a fix
  advisory has settled.
- Red Hat publishes what is *not* affected in the same file, as
  definitions written so they can never hold. Those are not read as
  unfixed flaws.

The file for one release is several hundred megabytes, and most of it is
not wanted. Krino reads it once a day, the first time an image of that
release is scanned (about 25 seconds for RHEL 8 and 50 for RHEL 9, nearly
all of it unpacking), and keeps an index of one or two megabytes. If the
file has not changed it is not downloaded again. Offline, the index
already there is used.

This closed the last five places where Krino disagreed with Red Hat in
the [benchmark](benchmark.md#krinos-own-misses-and-wrong-answers).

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

## Matching engines

Three engines run by default, and they are chosen to fail differently rather
than to agree loudly ([consensus.md](consensus.md)):

- **Grype** — package-name and CPE matching over `grype-db`; broad coverage.
- **Trivy** — `trivy-db` with vendor advisory precedence.
- **Clair** (`claircore`'s `libindex`/`libvuln`, Apache-2.0) — matches RHEL
  content through **repository-to-CPE mapping** rather than package names. That
  is a structurally different method, so when Clair and Grype disagree about a
  UBI package it usually means something real about the mapping or the
  advisory, not that one database is a day behind. It is also already deployed
  wherever Quay is, so its reports can often be consumed rather than recomputed.
- **govulncheck** — symbol-level reachability for Go; its silence is a
  reachability statement, not a coverage gap.
- **osv-scanner** — an independent read on language ecosystems.

## The EU Vulnerability Database

ENISA, the EU's cybersecurity agency, runs a vulnerability database at
[euvd.enisa.europa.eu](https://euvd.enisa.europa.eu). Krino reads the list
of vulnerabilities it marks as exploited.

- **It counts as CISA's list does.** A vulnerability either catalogue
  records as used in real attacks is marked fix now, unless it is proven
  unused where it runs. The report says which catalogue said so, and gives
  the EUVD number.
- **It is mostly the same list, and not only that.** On 24 December 2026
  the EU list held all 1,867 of CISA's entries and 35 more.
- **It is read once a morning.** The database has no single file of the
  list, so reading it takes about twenty requests. Krino keeps what it read
  and asks again after twelve hours.
- `--euvd ""` on `krino scan` turns it off.

Krino does not read the rest of the EU database: its descriptions, scores
and product names for vulnerabilities that are not marked as exploited.

## Offline

Krino keeps a copy of the three attack-data sources (CISA KEV, EPSS and the
EU list) each time it reads them, in `attack-data` under the advisory
directory. A scan with `--offline`, or one where a source does not answer,
uses the copy.

- A copy up to 30 days old is used. Older than that it is left out, and the
  report says attack data is missing.
- The report always says when a copy was used. When the copy is three days
  old or more, the summary says how old, and that attacks reported since
  are not in it.
- To carry attack data to a machine with no connection, copy the
  `attack-data` directory with the rest of the advisory directory.
- A scan that has never had a connection has no copy, and says so.

A local cached vulnerability database is a requirement, not an optimisation:
air-gapped clusters are common in exactly the regulated environments that run
virtual machines on Kubernetes, and scan latency in CI matters.
