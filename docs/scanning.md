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
`--insecure-skip-tls-verify` exists because expired and mismatched certificates
exist, but a scan that used it warns on the way in and records a gap on the way
out: *"the registry's identity was not established, so treat this inventory as
unverified"*.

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

## Known limits

- **rpm is not implemented.** A Red Hat, Fedora or SUSE image is detected and
  reported as a *gap* — "its OS packages are missing from the inventory, and
  that is a gap rather than a clean result" — rather than returning an empty,
  reassuring list. This is the next thing to build.
- **One matcher of Krino's own.** Only OSV is wired up as a matcher. Trivy,
  Grype and SARIF reports can be reconciled with it through
  `krino plan --import`; see [plan-of-attack.md](plan-of-attack.md).
- **Go programs are inventoried; Java archives are not** yet. A distroless
  image built from Go programs scans fully, including whether each vulnerable
  function is compiled in. One built from Java archives scans as empty, and
  says so.
- **Distro advisory feeds** (Red Hat CSAF, Alpine secdb, Ubuntu OVAL) are not
  wired in, so OSV's distro coverage is doing all the work; the CSAF ingestion
  that solves backport blindness properly is still ahead.
