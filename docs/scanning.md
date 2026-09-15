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

Scanning two builds of the same image shows the machinery doing its job:

```
$ krino scan mcr.microsoft.com/dotnet/runtime-deps:8.0.0-bookworm-slim
pulled … in 2.6s: 92 package(s)
matched against 66727 advisories across [Debian]
87 findings — 0 to act on now, 61 to schedule, 26 monitored

$ krino scan mcr.microsoft.com/dotnet/runtime-deps:8.0-bookworm-slim
pulled … in 2.9s: 92 package(s)
36 findings — 0 to act on now, 23 to schedule, 13 monitored
```

The older build carries 87 findings, two of them with a version to upgrade to;
the current build carries 36 and nothing fixable, because everything with a fix
has already been applied and what remains is unfixed or unassessed upstream.
That is the honest shape of a well-maintained image, and a scanner that
reported differently would be wrong.

## Known limits

- **rpm is not implemented.** A Red Hat, Fedora or SUSE image is detected and
  reported as a *gap* — "its OS packages are missing from the inventory, and
  that is a gap rather than a clean result" — rather than returning an empty,
  reassuring list. This is the next thing to build.
- **One engine.** Only OSV is wired up, so `pkg/consensus` has nothing to
  reconcile yet. Grype and Trivy come next; Clair after.
- **No Go binary or Java archive inventory** yet, so a distroless image built
  from static binaries scans as empty — and says so.
- **Distro advisory feeds** (Red Hat CSAF, Alpine secdb, Ubuntu OVAL) are not
  wired in, so OSV's distro coverage is doing all the work; the CSAF ingestion
  that solves backport blindness properly is still ahead.
