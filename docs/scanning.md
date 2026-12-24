# Scanning a real image

```
krino scan mcr.microsoft.com/dotnet/runtime-deps:8.0-bookworm-slim
krino scan myregistry.example.com/payments:1.8.2 --output scan.json --fail-on act_now
krino scan quay.io/acme/api@sha256:9f2c... --platform linux/arm64 --offline
```

No daemon, no socket, no local container engine. The image is pulled over the
OCI distribution spec, using the credentials already in
`$XDG_RUNTIME_DIR/containers/auth.json`, `~/.docker/config.json` or a cloud
credential helper.

## Private registries

Credentials come from whichever of these you already have, tried in this order,
with the winning source printed at the top of every scan so a wrong account is a
five-second diagnosis:

```
credentials, in order: pull secret /tmp/regcred.json (1 registry) → docker config and credential helpers → anonymous
```

| Source | Flag | Notes |
| --- | --- | --- |
| Explicit credentials | `--username` / `--password`, `--password-stdin`, `--token` | `--password-stdin` keeps the secret out of the process list and shell history |
| Kubernetes pull secret | `--pull-secret FILE` | A `Secret` in JSON **or** YAML as `kubectl get secret -o yaml` prints it, or the bare `.dockerconfigjson`. `stringData` works too |
| Docker or Podman file | `--auth-file FILE` | Both use the same `auths` shape, so one reader serves both |
| Podman, Buildah, CRI-O | *(automatic)* | `REGISTRY_AUTH_FILE`, `$XDG_RUNTIME_DIR/containers/auth.json`, `~/.config/containers/auth.json` — where Docker's own keychain does not look |
| Docker config and credential helpers | *(automatic)* | `~/.docker/config.json`, plus `docker-credential-*` helpers for ECR, GCR and ACR |
| Anonymous | `--anonymous` | Explicitly ignores stored credentials, which is what you want on a machine with stale ones |

```
kubectl get secret regcred -n payments -o yaml > regcred.yaml
krino scan registry.internal:5000/payments:1.8.2 --pull-secret regcred.yaml

echo "$REGISTRY_TOKEN" | krino scan ghcr.io/acme/api:1.2 --username acme-bot --password-stdin
```

Docker Hub is filed under four different names across these files —
`docker.io`, `index.docker.io`, `registry-1.docker.io` and
`https://index.docker.io/v1/` — so they are all normalised to one key. A
credential stored under any spelling is found when an image names another.

**Internal certificate authorities.** `--ca-cert bundle.pem` adds your CA to the
trust store, which is the right answer for a self-signed registry.
The single-image CLI requires explicit `--anonymous` when certificate
verification is disabled or the registry library selects HTTP. These pulls
record an inventory gap. Supply a trusted HTTPS endpoint for authenticated
use. Do not mix anonymous mode with credential flags.

Credential files must be regular files up to 4 MiB. The single-image CLI
limits password input on stdin to 64 KiB. Credential keys can specify an
HTTPS authority or a hostname with an optional port and repository prefix.
The most specific matching path wins within one file. Host aliases with
conflicting credentials and malformed scopes are rejected. Fix invalid
ambient Podman files before retrying. Review Docker helpers and integration
policies separately.

Archive handling rejects absolute or parent paths and invalid whiteouts.
Both uncompressed layer bytes and logical member sizes are bounded by the
per-layer limit. A limit violation fails the read. This does not bound
aggregate memory or time across layers.

**When authentication fails**, the error says which case it is rather than
printing a bare `UNAUTHORIZED`: credentials rejected, credentials accepted but
without pull access, or a certificate that could not be verified — each with the
flag that addresses it.

Credentials are never logged, never written into scan output, and never travel
in a bundle. A scan result is a document people forward; a password that reaches
it has leaked.

## What it does, in order

1. **Pull and flatten.** Layers are applied in order, so a file replaced in a
   later layer wins and a whiteout marker deletes it — the scan sees what the
   runtime would see, not the union of every layer. Only the paths worth reading
   are kept in memory, which is what lets a 28 MB layer be walked without
   holding it.
2. **Read the package databases.** dpkg (`var/lib/dpkg/status`), apk
   (`lib/apk/db/installed`), npm lockfiles and Python `dist-info` metadata
   today. Two details matter more than they look: only packages whose dpkg
   status says *installed* are reported, because a purged package leaves its
   stanza behind; and the **source package** is carried, because distro
   advisories are written against source names and matching binary names is
   where backport blindness starts.
3. **Match.** Advisory archives are downloaded per ecosystem from OSV and cached
   (`--db`, default under the user cache directory). The same archives are the
   air-gapped path: carry the zip in, point `--db` at it, run `--offline`.
4. **Enrich.** CISA KEV and EPSS are applied *after* matching — they rank what
   was found and never find anything. Each takes a URL or a local file.
5. **Correlate, score, report.** A freshly pulled image has no agent watching
   it, so every finding is `unobserved`, and the report says so rather than
   treating it as safe.

## Version comparison is the part that has to be right

Every ecosystem orders versions differently, and being wrong in either
direction is expensive. Debian and Alpine orderings are implemented to their
specifications rather than approximated — `2.38.1-5+b1` is older than
`2.38.1-5+deb12u1`, `1.0~rc1` is older than `1.0`, and `1.0_rc1` is older than
`1.0` while `1.0_p1` is newer. Language ecosystems use a numeric-aware
comparison that handles the common shapes and is honestly approximate for the
exotic ones.

## What the distro thinks is carried through

Debian tags advisories with an urgency. `unimportant` means it assessed the
issue and decided it does not warrant a security update; those findings keep
their place in the list but their severity is floored and the assessment is
printed. `end-of-life` and `not yet assigned` are recorded too — though a
known fixed version always outranks the tag, because an advisory that names the
version carrying the fix has already answered the question.

## Worked example

Scanning two builds of the same image shows the machinery doing its job
(vulnerability data as of 7 December 2026):

```
$ krino scan mcr.microsoft.com/dotnet/runtime-deps:8.0.0-bookworm-slim
494 findings — 8 to act on now, 162 to schedule, 324 monitored, 0 suppressed

$ krino scan mcr.microsoft.com/dotnet/runtime-deps:8.0-bookworm-slim
266 findings — 0 to act on now, 51 to schedule, 215 monitored, 0 suppressed
```

The older build carries 494 findings, 239 of them with a fixed version in
Debian 12. The current build carries 266, of which 11 have a fix Debian
published after that build was made; the rest are unfixed or unassessed
upstream. Moving from the old build to the current one clears 228 findings and
introduces none (`krino rebase`).

### Checked against Trivy and Grype

The same old build, scanned the same day by Trivy 0.76.2 and Grype 0.122.0 and
reconciled with `krino plan --import`:

| | Krino | Grype | Trivy |
|---|---|---|---|
| Findings reported | 494 | 467 | 490 |

467 findings were reported by all three. The 16 that only the other tools
reported are all Debian `TEMP-` placeholders, issues the Debian tracker holds
before a CVE exists, which Krino's advisory data does not carry. The 20 only
Krino reported are issues Debian has not assessed yet or rates unimportant; the
plan names that as the likely cause and leaves them for a person to confirm.
The three tools named the same fixed version for every finding they shared.

### Bugs this comparison found

Earlier versions of this page reported far fewer findings, and fewer of them
fixable. Three matcher bugs were behind that, each found by checking Krino's
output against reality, and each now held by a test:

- When a Debian advisory listed affected versions explicitly, the matcher
  skipped the fixed version in the same record, so most fixable findings read
  as unfixed (`TestAListedVersionStillGetsTheFixFromTheRange`).
- Debian files advisories under the source package (`glibc`), but the matcher
  looked them up by the installed package's name (`libc6`). Every package whose
  name differs from its source was missed: on this image all of glibc, gnutls,
  perl and systemd (`TestDistroAdvisoriesAreFoundThroughTheSourcePackage`).
- Debian publishes each flaw once per CVE and again inside the security
  advisory (DSA, DLA) that fixed it, and both were counted
  (`TestASecurityAdvisoryDoesNotCountItsCVEsTwice`).

## rpm images

Krino reads the rpm database straight from the image layers, without rpm:

| Format | Where | Used by |
| --- | --- | --- |
| SQLite (`rpmdb.sqlite`, with its write-ahead log) | `/var/lib/rpm`, `/usr/lib/sysimage/rpm` | RHEL 9+, UBI 9, CentOS Stream 9, Rocky and Alma 9, Fedora, Amazon Linux 2023 |
| Berkeley DB hash (`Packages`) | `/var/lib/rpm` | RHEL 7 and 8, UBI 7 and 8, CentOS 7, Amazon Linux 2 |
| NDB (`Packages.db`) | `/usr/lib/sysimage/rpm` | SUSE Linux Enterprise 15, openSUSE Leap and BCI images |

rpm-ostree's `/usr/share/rpm` is read too. Every format is parsed from bytes
someone else built, so offsets are bounds-checked, page chains are guarded
against loops, and the readers are fuzzed. On nine real images (UBI 7, 8 and
9, Rocky 9, AlmaLinux 9, CentOS Stream 9, Amazon Linux 2023, SUSE BCI 15.6,
openSUSE Leap 15.6) the package lists, versions, epochs, source packages,
module streams and owned-file lists are identical to `rpm -qa` and `rpm -qal`
(`TestRealDatabases`, with `KRINO_RPMDB_SAMPLES` pointing at copies).
Version comparison is rpm's own algorithm: it passes rpm's test suite and
agrees with rpm's library on 3,000 random pairs (`TestRPMVercmpAgainstRPM`).

**How rpms are matched.** rpm distributions publish advisories per product,
not per package, so every match is scoped to the products the package can
have come from:

- **Red Hat.** Red Hat-built images record the repositories their packages
  were installed from (content sets, in `/root/buildinfo`), and Red Hat's
  repository-to-CPE map turns those into products: a package from the
  OpenShift repository is judged by OpenShift advisories, one from BaseOS by
  RHEL's. Content sets are gathered from every layer, because an image built
  on UBI replaces the base image's record with its own. An image without the
  record is matched against core RHEL (BaseOS, AppStream, CRB) and the report
  says so. RHEL 8 module builds are judged only by fixes for module builds.
- **Rocky Linux and AlmaLinux** by their own advisories first, then by Red
  Hat's core RHEL advisories for CVEs their own feed does not mention (Rocky's
  feed misses part of the RHEL 9.4 cycle).
- **CentOS** (Stream, and OKD images built on it) has no advisory feed: it is
  matched against RHEL's and reported as approximate.
- **SUSE** by every SUSE Linux Enterprise product of the same service pack,
  including LTSS and ESPOS: once a service pack leaves general support its
  fixes are published only there, and leaving them out would drop real flaws
  from the report. A package shipped alongside an update's subject (brotli
  rebuilt in "Security update for curl") does not inherit the subject's CVEs.
- Advisories are matched by binary package name and, failing that, by source
  package: Red Hat's RHSA-2026:2786 lists `glibc` but not `glibc-common`,
  built from the same source at the same version.
- One finding per CVE. A CVE takes its advisory's CVSS score only when it is
  the advisory's only CVE; otherwise its own CVE record supplies the score.

**Language packages the distribution installed** (Python libraries from
`python3-*` rpms or debs, Go programs from an rpm) are marked `managed_by` the
OS package, found through rpm's file lists and dpkg's `.list` files, and are
judged by the distribution's advisories only. On UBI 9 this removed 21 PyPI
findings against Red Hat's backported `python3-setuptools`, `python3-urllib3`
and friends, which Red Hat had already fixed.

**Checked against Trivy 0.76 and Grype 0.122** (December 2026), counting
fixed rpm vulnerabilities as (package, CVE):

| Image | Krino | Trivy | Grype | Missed by Krino, found by both others |
| --- | --- | --- | --- | --- |
| `ubi9/ubi:9.4-947` | 623 | 594 | 620 | 0 |
| `ubi8/ubi:8.9-1028` | 480 | 459 | 480 | 0 |
| `rockylinux:9.3` | 652 | 627 | 644 | 0 |
| `almalinux:9.3` | 633 | 598 | 630 | 0 |
| `bci/bci-base:15.5` | 364 | 130 advisories | 324 | 0 |

Krino's extras are advisories newer than the other tools' databases, fixes Red
Hat shipped in bug-fix advisories (RHBA) that list CVEs, and, on RHEL, fixes
for packages that advisories name only by their source. Grype's remaining
SUSE extras (11) come from SUSE OVAL data that SUSE's OSV export does not
carry; Trivy's remaining Rocky extras come from Rocky's repository metadata.

Loading Red Hat's archive (about 300 MB of advisories) takes about a gigabyte
of memory during a scan.

### Amazon Linux, Oracle Linux and Fedora

None of the three publishes OSV data, so each is read from its own source,
converted to the same advisory records, and scoped to its release:

| Distribution | Source | Why that source |
| --- | --- | --- |
| Amazon Linux 2 and 2023 | `updateinfo` in Amazon's core repository (what `dnf updateinfo` reads), every ALAS with its CVEs and fixed builds | It is Amazon's own record and it is complete: 2,568 advisories for AL2023 |
| Oracle Linux 7 to 10 | Oracle's OVAL feed, every ELSA, evaluated through its tests (package object, "less than" state), not its comments | Once a release leaves public support (Oracle Linux 7, December 2024) its fixes go only to Extended Support and the public repository stops changing: read from the repository, a fully updated 7.9 image looked clean while 67 fixed flaws applied |
| Fedora | Bodhi, Fedora's update system: every stable security update for the release, with CVEs from its bugs and notes | The repository's `updateinfo` describes only updates still current, so an update superseded by a later one took its CVEs with it (620 security updates against Bodhi's 1,790 for Fedora 43) |

Every download is over HTTPS; Amazon's file is also checked against the
checksum in the repository index. Fedora's refresh takes about 80 seconds
(Bodhi's pages are fetched six at a time).

**Separate build lines.** Oracle publishes FIPS-certified builds (`…_fips`,
epoch 10) and Ksplice userspace builds (`.ksplice1.`, epoch 2) beside the
regular ones. Their raised epochs make every regular build compare as older,
so a fix for one line is only ever compared with that line, as module streams
already were. Before this, a current Oracle Linux 9 image showed 202
findings; it has 4.

**Two collector fixes found on the way.** Oracle Linux 9's image holds a
near-empty rpm database in `/usr/lib/sysimage/rpm` beside the real one in
`/var/lib/rpm`. The collector took the first by location and read the image
as having nothing installed, without a gap. Every database present is now
read and the fullest used, and an empty one is a gap, not a clean image.

**Checked against Trivy 0.76 and Grype 0.122** (December 2026), fixed rpm
vulnerabilities as (package, CVE):

| Image | Krino | Trivy | Grype | Missed by Krino, found by both others |
| --- | --- | --- | --- | --- |
| `amazonlinux:2023.6.20241212.0` | 471 | 461 | 188 | 0 |
| `amazonlinux:2.0.20240109.0` | 343 | 328 | 203 | 0 |
| `oraclelinux:7.9` | 75 | 67 | 56 | 0 |
| `oraclelinux:8.9` | 537 | 514 | 256 | 0 |
| `oraclelinux:9` (current) | 4 | 0 | 20 | 0 |
| `fedora:43` (current) | 29 | not supported | 26 | 0 |

Krino finds everything Trivy does on each image. Its extras are advisories
newer than the other tools' databases, and CVEs vendors list that the others
drop (Amazon's ALAS2023-2026-3571 names CVE-2014-0475 for glibc). Trivy
reports nothing on current Oracle Linux 9, consistent with reading its empty
database. Grype's extras on Oracle are its FIPS-build matches (37) and PyPI
matches against Python libraries Oracle's rpms installed (3); on Fedora its
one extra is an update Krino reports under the CVE its notes name.

### What Red Hat has not fixed

Red Hat's fix advisories only say which builds fix a CVE. Which packages are
affected with no fix yet, have a deferred fix, or will not be fixed is
published only as CSAF VEX, one document per CVE. For RHEL and UBI, CentOS,
Rocky and AlmaLinux images Krino reads it as the last layer of matching:

- **Only what fixes do not settle.** A CVE that a fix advisory in scope
  already covers for the package (fixed, or fixed in a version already
  installed) is never re-reported from VEX.
- **Scoped like fixes.** VEX names products coarsely (`enterprise_linux:9`,
  `openshift:4`); a VEX product applies when it covers one of the image's
  products, so `openshift:4` covers an OpenShift 4.16 repository but RHEL 8's
  statement says nothing about RHEL 9. Module streams must match.
- **By binary or source.** Red Hat names some unfixed packages by binary
  (`gawk`) and some by source (`python-chardet.src`); both are matched, the
  binary row first.
- **States kept apart.** `not_fixed` (affected, no fix yet), `fix_deferred`,
  `wont_fix` (will not fix, or outside the support scope, with the reason in
  the finding) and `under_analysis`. The severity is the CVSS vector Red Hat
  gives for that product, or else Red Hat's impact rating.

The index. Red Hat publishes a dated archive of every VEX document (about
460 MB compressed) and lists of documents changed or deleted since. The first
scan that needs it streams the archive straight into an index (3 MB on disk,
about 3.5 minutes and 1 GB of memory, once); every later refresh fetches only
the documents changed since, eight at a time, and rebuilds from the archive
only when more than 4,000 changed. Loading the index for a scan takes about a
second and 28 MB: it is read record by record into interned tables, because
Red Hat lists every binary of a build separately (2.3 million product and
package pairs across 33,600 CVEs).

Red Hat says the same thing a second time in its definitions (OVAL),
which name binary packages where VEX names sources. Krino reads both and
lets the definitions decide which of a source's packages a flaw is about:
see [Red Hat: two publications, read together](data-sources.md#red-hat-two-publications-read-together).

**Checked against Trivy 0.76** (December 2026, before the definitions
were read as well), unfixed rpm vulnerabilities as (package, CVE):

| Image | Krino | Trivy | Both | Notes |
| --- | --- | --- | --- | --- |
| `ubi9/ubi:9.4-947` | 509 | 508 | 506 | Trivy's other 2 have a fix in an RHSA newer than its database |
| `ubi8/ubi:8.9-1028` | 598 | 582 | 582 | Krino's 16 extras were VEX statements about the sources of Python module packages (e.g. CVE-2026-4786), which the definitions show are not about this image's packages. Krino no longer reports them |
| `rockylinux:9.3` | 567 | none | | Trivy does not report unfixed flaws for Rocky |

On the shared ones the states agree: Trivy reports Red Hat's "fix deferred"
as plain "affected", where Krino keeps the distinction.

## Language runtimes

The official Node.js, Python and Java images do not install their runtime
with a package manager. They build or unpack it under `/usr/local` or
`/opt`, where no package database lists it. A scanner that reads only
package databases has nothing to say about an image built on a runtime
that stopped getting fixes years ago.

Krino finds these runtimes by the file in which each states its own
version:

| Runtime | Read from |
|---|---|
| Node.js | `include/node/node_version.h` |
| Python | `include/python3.X/patchlevel.h` |
| Java | the `release` file in the runtime's directory, which also names who built it (Eclipse Temurin, Amazon Corretto, Azul Zulu, Microsoft, Red Hat, BellSoft, SAP, IBM, Oracle) |
| Go toolchain | `/usr/local/go/VERSION` |

Each one found is in the inventory and the
[bill of materials](bill-of-materials.md), and the report says two things
about it, from endoflife.date:

- **Whether its release line still gets security fixes.** One that does
  not is marked unsupported, with the date fixes stopped.
- **Whether it is the latest release of its line**, for Node.js, Python
  and Go. One that is not is marked behind, with the latest release. For
  Java this is not said: each maker numbers its releases differently, and
  the latest release is given for you to compare.

```
lifecycle: Node.js 20.20.2 in /usr/local stopped receiving security fixes on 2026-04-30
```

What it does not do: look up the runtime's own vulnerabilities one by
one. Krino's advisory sources cover distribution packages and libraries,
and none of them is a list of flaws in the Node.js, Python or Java
runtime. Keeping a runtime on the latest release of a supported line is
what closes them, and that is what the two checks tell you.

A runtime the distribution installed is not listed this way. Its
operating system package is in the inventory already, and the
distribution's advisories are what it is judged by. A Java runtime whose
`release` file does not say who built it is listed, and reported as a gap:
there are nobody's support dates to look up.

## Known limits

- **rpm distributions without a feed.** Photon and openEuler images are read,
  and reported as a gap: their packages are listed but not checked. See
  [rpm images](#rpm-images).
- **Unfixed flaws outside the Red Hat family.** Amazon, Oracle, Fedora and
  SUSE publish fixes; what they have not fixed yet is not read.
- **One matcher of Krino's own.** Only OSV is wired up as a matcher. Trivy,
  Grype and SARIF reports can be reconciled with it through
  `krino plan --import`; see [plan-of-attack.md](plan-of-attack.md).
- **Go programs and Java archives are inventoried.** A distroless image
  built from Go programs scans fully, including whether each vulnerable
  function is compiled in. Java libraries are read from inside jar, war and
  ear files, including the ones nested in a Spring Boot application; see
  [java-and-ai.md](java-and-ai.md). A Java archive that cannot be identified
  is reported as a gap.
- **Distro advisory feeds** come through OSV. For Red Hat that is Red Hat's
  own data (Red Hat publishes its CSAF advisories as OSV), so backported
  fixes are judged by Red Hat's fixed builds, not upstream versions. Red Hat's
  VEX is read directly for what is unfixed (below). Alpine secdb and Ubuntu
  OVAL are not read directly.
