# Releases: how one is made, and how to check one

## Checking a release you downloaded

Each release has one binary per platform, a list of what went into each
binary, and one checksum file.

```sh
# 1. The file is the one the release names.
sha256sum --check --ignore-missing SHA256SUMS

# 2. It was built by this project's release workflow, from this repository,
#    at the tag you expect. Needs the GitHub CLI.
gh attestation verify krino_v1.2.3_linux_amd64 --repo radmike78/scanner
```

The second check does not rely on a key anybody keeps. GitHub signs a
statement at build time saying which workflow, in which repository, at
which commit, produced a file with that checksum. The statement is recorded
in a public log, so it cannot be made quietly or changed afterwards.

To see what a binary is made of, open its `.cdx.json` file: every Go module
compiled into it, with exact versions, in CycloneDX form. It is read from
the binary itself, not from a list of what the build was allowed to use.
`go version -m krino_v1.2.3_linux_amd64` shows the same record.

### Rebuilding it yourself

A release can be rebuilt to the same bytes. With the Go version named in
`go.mod`:

```sh
git checkout v1.2.3
scripts/release_build.sh v1.2.3 /tmp/krino-rebuild
diff /tmp/krino-rebuild/SHA256SUMS SHA256SUMS
```

No difference means the published files are what this source produces. The
release workflow does this check itself, in a second directory, and stops
if anything differs.

## Making a release

1. `main` is at the commit to release, and the checks in `CLAUDE.md` pass.
2. Push a tag: `git tag v1.2.3 && git push origin v1.2.3`.
3. The **Release** workflow then:
   - runs lint and every test;
   - builds for Linux (amd64, arm64), macOS (amd64, arm64) and Windows;
   - builds a second time in another directory and compares checksums;
   - checks that the binary reports the tagged version;
   - signs the build statement;
   - creates a **draft** release with the files attached.
4. A person reads the draft and publishes it. The workflow never publishes
   on its own.

What a release does not have yet: a container image of Krino, packages for
`dnf` or `apt`, and a signed Windows or macOS installer. The binary is the
whole product; it needs nothing installed beside it to scan.
