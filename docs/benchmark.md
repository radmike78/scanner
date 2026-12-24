# How accurate is it? A measured comparison

Krino, Trivy and Grype were given the same nine images and asked which
operating system packages are vulnerable. Each answer was checked against
what the image's own vendor says. This page gives the numbers, how they
were made, and what they do not show.

Measured on 24 December 2026 with Trivy 0.76.2, Grype 0.122.0 and Krino at
the commit that added this page. Anyone can [run it again](../bench/README.md).

## The result

Across eight images on releases their vendor still answers for, the
vendors list 1,181 vulnerable package and CVE pairs.

| | Found, of the 1,181 | Missed | Reported, and the vendor says it is not vulnerable |
|---|---|---|---|
| **Krino** | 1,181 (100%) | 0 | 0 |
| **Grype** | 1,176 (99.6%) | 5 | 0 |
| **Trivy** | 1,173 (99.3%) | 8 | 0 |

All three agree with the vendors to within one percent, and none reported
something the vendor says is fixed or never applied.

**Read this before quoting it.** The gap between the three is small, and
it is not a ranking:

- The three did not have data of the same hour. Krino reads Debian's
  tracker directly and fetched it sixteen minutes after the benchmark did.
  Trivy's and Grype's data is built by their projects and was from the day
  before (19:14 and 06:20 UTC on 23 December). A CVE Debian added in
  between is a miss for them here and would not be a day later.
- Two of Grype's five misses are one krb5 CVE, in two images, that Trivy's
  later data has. That is what a newly added CVE looks like. The other
  three are zlib CVEs.
- Trivy's eight are all in nginx. Grype's older data has all eight, so
  those are not timing. Two of them Debian marks unimportant.
- A run on another day will give slightly different numbers.

## What the benchmark changed

The first run, an hour earlier, did not look like this:

| Krino, first run | Found | Missed | Reported, and the vendor says not vulnerable |
|---|---|---|---|
| Before | 1,176 of 1,181 | 5 | 9 |
| After | 1,181 of 1,181 | 0 | 0 |

Every one of those fourteen was on Debian, and all had one cause. Krino
was reading Debian's data from a republished copy, and the copy ran behind
the original: it still listed CVEs Debian had since marked as not
affecting a package, and did not yet have the newest ones. A further 40
reports were for CVEs that Debian's tracker gave no answer for, most of
them no longer listed for that package at all.

Krino now reads [Debian's tracker itself](data-sources.md#debian-the-tracker-not-a-copy-of-it),
as Trivy and Grype do. Both runs are kept in `bench/results/`.

That is what the benchmark is for. It is run to find where Krino is wrong.

## Each image

| Image | Release | Vendor lists | Krino | Trivy | Grype |
|---|---|---|---|---|---|
| debian 12 slim | Debian 12 | 108 | 108 | 108 | 107 |
| nginx 1.25 | Debian 12 | 564 | 564 | 556 | 562 |
| python 3.9 slim | Debian 13 | 247 | 247 | 247 | 247 |
| postgres 16 | Debian 13 | 163 | 163 | 163 | 162 |
| alpine 3.18.0 | Alpine 3.18 | 22 | 22 | 22 | 22 |
| alpine 3.20 | Alpine 3.20 | 1 | 1 | 1 | 1 |
| node 20 alpine | Alpine 3.23 | 46 | 46 | 46 | 46 |
| redis 7.0 alpine | Alpine 3.20 | 30 | 30 | 30 | 29 |

Each image is pinned to a digest in `bench/images.txt`, so a later run
measures the same bytes. Some are old on purpose: an image with nothing to
find proves little.

## The ninth image: a release nobody answers for

`debian:11-slim` is past its end of life, and Debian's tracker no longer
says anything about it. There is nothing to check an answer against, so it
is left out of the totals.

The three scanners disagree widely on it: Trivy reported 228, Grype 111
and Krino 7. None of those can be called right or wrong here. Krino does
say plainly that the release stopped receiving security fixes on 31 August
2026, which is the finding that matters for that image.

## Reports the vendor has no answer for

Some reports are for a CVE the vendor's data says nothing about, for that
package in that release. They are counted for nobody.

| | Reports with no vendor answer, in the eight images |
|---|---|
| Krino | 0 |
| Trivy | 0 |
| Grype | 26 |

Grype's are on Alpine, where it also reports CVEs that Alpine's security
database, which lists fixes, does not carry. They may be real
vulnerabilities with no fix yet. This benchmark cannot tell.

## Speed

Krino was the slowest of the three on every image.

| | Fastest image | Slowest image |
|---|---|---|
| Trivy | 0.1 s | 0.5 s |
| Grype | 2.7 s | 6.9 s |
| Krino | 1.2 s | 10.6 s |

Krino does more in a scan than match packages: it reads every file for
credentials and signs of harm, and looks inside application archives. That
is not an excuse for a user who only wants the list. It is the next thing
to measure and improve.

## How it decides who is right

Nothing in the benchmark uses Krino's code.

- What is installed is read from the image's own package database.
- What is vulnerable is the vendor's own data: Debian's security tracker
  and Alpine's security database.
- Whether an installed version is older than a fix is asked of the
  vendor's own tool, `dpkg` or `apk`, running inside the image.

A scanner's report is **right** when the vendor says that package is
vulnerable to that CVE in that release, and **wrong** when the vendor says
the installed version is fixed or was never affected.

## What this does not show

- **It is not proof that the vendor is right.** It measures agreement with
  the vendor. Krino now reads the same Debian file the benchmark checks
  against, so 100% shows that Krino reads it, maps packages and compares
  versions correctly. It does not show the file is complete.
- **Only Debian and Alpine.** Red Hat, Ubuntu, SUSE, Amazon and Oracle
  images are not measured here yet. Earlier comparisons on those are in
  [the scanning notes](scanning.md), and are not of this standard.
- **Only operating system packages.** Libraries from Python, Java, Node
  and Go have no vendor whose answer settles the question, so they are not
  measured.
- **For Alpine, only vulnerabilities with a fix.** Alpine's security
  database lists fixes. A vulnerability with no fix yet is not in it.
- **Nine images, one day.** It is a sample.
- **Whether a vulnerability matters.** This counts what is present. Which
  of them needs fixing is the rest of what Krino does, and no benchmark
  here measures that.
