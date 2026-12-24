# The accuracy benchmark

`bench.py` asks Krino, Trivy and Grype the same question about the same
image, and checks each answer against what the image's own vendor says.
The results, and what they do and do not show, are in
[docs/benchmark.md](../docs/benchmark.md).

## Run it

You need Podman, Python 3, `trivy` and `grype` on your PATH, and a built
`krino`. Bring all three scanners' data up to date first, so the
comparison is of the same day:

```sh
trivy image --download-db-only
grype db update
bin/krino scan docker.io/library/debian:12-slim --db ./krino-db    # fetches Krino's data
bin/krino scan docker.io/library/alpine:3.20 --db ./krino-db

python3 bench/bench.py --krino bin/krino --db ./krino-db \
    --work /tmp/krino-bench --out bench/results/$(date -u +%F).json
```

It runs as your normal user. It pulls each image, saves it to a file, and
gives all three scanners that same file.

## What is in this directory

| File | What it is |
|---|---|
| `bench.py` | The benchmark. Python standard library only |
| `images.txt` | The images, each pinned to a digest |
| `results/` | One file per run: the totals, each image, and every miss and wrong answer by name |

## How it decides who is right

Nothing in it uses Krino's code.

- **What is installed** is read from the image's own package database,
  copied out of the image without running it.
- **What is vulnerable** is the vendor's own data: Debian's security
  tracker, and Alpine's security database.
- **Whether a version is older than a fix** is asked of the vendor's own
  tool, `dpkg` or `apk`, running inside the image with no network.

Each answer a scanner gives then falls into one of four groups:

| Group | Meaning |
|---|---|
| right | The vendor says this package is vulnerable to this CVE in this release |
| missed | The vendor says so, and the scanner did not report it |
| wrong | The scanner reported it, and the vendor says the installed version is fixed or was never affected |
| no vendor answer | The scanner reported it, and the vendor's data says nothing either way. Not counted for or against |

## Adding an image

Add a line to `images.txt` with a label and a reference pinned to a digest.
It must be built on Debian or Alpine: those are the two vendors whose
answers the benchmark knows how to read.
