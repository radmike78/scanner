# The accuracy benchmark

`bench.py` asks Krino, Trivy and Grype the same question about the same
image, and checks each answer against what the image's own vendor says.
The results, and what they do and do not show, are in
[docs/benchmark.md](../docs/benchmark.md).

## Run it

You need Podman, Python 3, `trivy` and `grype` on your PATH, and a built
`krino`. Bring all three scanners' data up to date first, so the
comparison is of the same day. Krino fetches the data for a distribution
the first time it scans an image built on it, so scan one of each:

```sh
trivy image --download-db-only
grype db update
while read label image; do
  case "$label" in ''|'#'*) continue;; esac
  bin/krino scan "$image" --db ./krino-db > /dev/null
done < bench/images.txt

python3 bench/bench.py --krino bin/krino --db ./krino-db \
    --work /tmp/krino-bench --out bench/results/$(date -u +%F).json
```

It runs as your normal user. It pulls each image, saves it to a file, and
gives all three scanners that same file. `--only NAME` measures only the
images whose label contains NAME.

Do not run Trivy for anything else while it runs: Trivy lets one process
at a time use its cache, and the benchmark stops if it cannot.

## What is in this directory

| File | What it is |
|---|---|
| `bench.py` | The benchmark. Python standard library only |
| `oval.py` | Reads the definitions Red Hat, Canonical, SUSE, Oracle and AlmaLinux publish, and decides which hold for an image |
| `openscap_check.py` | Checks `oval.py` against OpenSCAP, the standard evaluator, on the same image |
| `images.txt` | The images, each pinned to a digest |
| `results/` | One file per run: the totals, each image, and every miss and wrong answer by name |

`oval.py` has unit tests in `scripts/test_bench_oval.py`.

## How it decides who is right

Nothing in it uses Krino's code or Krino's data.

- **What is installed** is asked of the image's own package manager.
- **Whether a version is older than a fix** is asked of the vendor's own
  tool, `dpkg`, `apk` or `rpm`, running inside the image with no network.
- **What is vulnerable** is the vendor's own data:

| Images built on | The vendor's answer | Judged |
|---|---|---|
| Debian | Debian's security tracker | package by package |
| Alpine | Alpine's security database | package by package |
| Red Hat, Ubuntu, SUSE Linux Enterprise | The definitions (OVAL) the vendor publishes: one for each CVE | CVE by CVE, for the image |
| Oracle Linux, AlmaLinux | The definitions the vendor publishes: its fixes only | CVE by CVE, for the image |
| Amazon Linux | The image's own `dnf`, asking Amazon's repositories for security fixes that are out | CVE by CVE, for the image |
| Rocky Linux | The image's own `dnf`. Reported apart: see below | CVE by CVE |

Each answer a scanner gives then falls into one of four groups:

| Group | Meaning |
|---|---|
| right | The vendor says the image is vulnerable to this CVE (for Debian and Alpine: in this package) |
| missed | The vendor says so, and the scanner did not report it |
| wrong | The scanner reported it, and the vendor says the installed version is fixed or was never affected |
| no vendor answer | The scanner reported it, and the vendor's data says nothing either way. Not counted for or against |

The three ways of judging count different things, so the results give
each its own totals and never add them together.

### The vendors' definitions

A definition is a small tree of tests: "curl is installed, is older than
7.76.1-29.el9, and is signed by Red Hat". `oval.py` evaluates the tree:

- A test of what is installed, of who signed it, or of which version is
  older is answered by the image's own package manager.
- A test of the running kernel has no answer for an image, which has no
  kernel running. A definition that depends on one is left out and
  counted as not decided. Almost all of Canonical's kernel definitions
  are like this.
- A file whose definitions ask for a signing key that no package in the
  image carries can never say "vulnerable". The image is then reported as
  **not judged**. openSUSE's files for Leap are like this for the
  official Leap images.

A vendor that publishes **a definition for each CVE** has answered for
the CVE: if none of its definitions holds, the image is not vulnerable. A
vendor that publishes **its fixes only** has said what each fix covers
and nothing about other packages. For those, a report is called wrong
only when the vendor's fix names the same package and says it is fixed.

**Why not OpenSCAP.** It is the standard evaluator, and it could not be
used for every vendor: reading a copy of an image's files, it stops with
a fault on Canonical's definitions, and it reads only the older of the
two kinds of signature an rpm can carry, so it calls Red Hat's newer
packages unsigned. `openscap_check.py` runs it where it does work and
compares. On three Red Hat images (9.4, 9 and 8), 99,016 definitions in
all, the two agreed on every one:

```sh
python3 bench/openscap_check.py IMAGE rhel-9-including-unpatched.oval.xml /tmp/work
```

### Advisories named instead of CVEs

A scanner may name a SUSE finding by SUSE's advisory (SUSE-SU-2026:4847-1)
and not by the CVE. SUSE publishes the CVEs each advisory fixes. A finding
named by an advisory is counted as a finding of each of them, whichever
scanner made it.

### Rocky Linux

Rocky publishes no definitions, and its advisory list names CVEs again on
later builds: its notice for curl 7.76.1-43 lists a CVE from 2022 that
curl 7.76.1-14 fixed. So its package manager lists, as waiting to be
fixed, CVEs the image already has the fix for. The benchmark measures the
Rocky image and reports it apart from the totals, with that said.

## Adding an image

Add a line to `images.txt` with a label and a reference pinned to a
digest. It must be built on one of the distributions in the table above.
An image on a release its vendor no longer answers for can be added too:
it is scanned, and left out of the totals.
