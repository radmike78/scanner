# How accurate is it? A measured comparison

Krino, Trivy and Grype were given the same 22 images and asked which
operating system packages are vulnerable. Each answer was checked against
what the image's own vendor says: Debian, Alpine, Canonical, Red Hat,
SUSE, Oracle, AlmaLinux and Amazon. This page gives the numbers, how they
were made, and what they do not show.

Measured on 24 December 2026 with Trivy 0.76.2, Grype 0.122.0 and Krino at
the commit that added this page. Anyone can [run it again](../bench/README.md).

## The result

Vendors publish their answers in different forms, so there are three
tables. They count different things and are not added together.

**Debian and Alpine, package by package.** Eight images. The vendors list
1,181 vulnerable package and CVE pairs.

| | Found, of the 1,181 | Missed | Reported, and the vendor says it is not vulnerable |
|---|---|---|---|
| **Krino** | 1,181 (100%) | 0 | 0 |
| **Grype** | 1,178 (99.7%) | 3 | 0 |
| **Trivy** | 1,173 (99.3%) | 8 | 0 |

**Red Hat, Ubuntu, SUSE, Oracle and AlmaLinux, CVE by CVE.** Ten images.
The vendors' definitions say these images are vulnerable to 2,854 CVEs.

| | Found, of the 2,854 | Missed | Reported, and the vendor says it is not vulnerable |
|---|---|---|---|
| **Krino** | 2,854 (100%) | 0 | 0 |
| **Grype** | 2,811 (98.5%) | 43 | 132 |
| **Trivy** | 2,796 (98.0%) | 58 | 0 |

**Amazon Linux, by its own package manager.** One image. Amazon's
repositories list fixes for 374 CVEs that the image does not have.

| | Found, of the 374 | Missed |
|---|---|---|
| **Krino** | 374 | 0 |
| **Grype** | 374 | 0 |
| **Trivy** | 373 | 1 |

Two more images were scanned and are left out of these tables, for
reasons given [below](#images-that-could-not-be-judged): Rocky Linux and
openSUSE Leap. So is `debian:11-slim`, which is past its end of life.

**Read this before quoting it.**

- **Krino was changed by this benchmark, and the others were not.** Every
  place Krino disagreed with a vendor was looked into and, where Krino
  was wrong, fixed. The table shows Krino after that. The first run is
  [below](#what-the-benchmark-changed). Trivy and Grype are shown as
  their projects ship them.
- **The three did not have data of the same hour.** Krino's was fetched
  at about 21:15 UTC, minutes before the run. Trivy's was built at 19:11
  UTC the same day and Grype's at 06:22 UTC that morning, the newest each
  project had published. A CVE a vendor added in between is a miss for
  them here and would not be a day later. Two CVEs Red Hat listed that
  day are 6 of Trivy's misses and 6 of Grype's for that reason.
- **It measures agreement with the vendor, not truth.** Where a vendor's
  two publications disagree with each other, which happens, a scanner
  that follows the other one is marked down.
- A run on another day will give slightly different numbers.

## By distribution

How many of what the vendor lists each scanner found, with the number it
reported that the vendor says is not vulnerable in brackets where there
were any.

| Built on | Images | Vendor lists | Krino | Trivy | Grype |
|---|---|---|---|---|---|
| Debian | 4 | 1,082 | 1,082 | 1,074 | 1,080 |
| Alpine | 4 | 99 | 99 | 99 | 98 |
| Ubuntu | 3 | 365 | 365 | 322 | 359 |
| Red Hat (UBI) | 3 | 1,665 | 1,665 | 1,659 | 1,628 (20 wrong) |
| SUSE Linux Enterprise | 2 | 473 | 473 | 467 | 473 (31 wrong) |
| AlmaLinux | 1 | 344 | 344 | 341 | 344 |
| Oracle Linux | 1 | 7 | 7 | 7 | 7 (81 wrong) |
| Amazon Linux | 1 | 374 | 374 | 373 | 374 |

What is behind the larger gaps:

- **Trivy on Ubuntu, 43 missed.** 17 on each Ubuntu 22.04 image and 9 on
  24.04. Canonical's definitions list each as affecting the release.
  Some are old and have no fix, such as CVE-2016-2781 in coreutils, and
  some are from this month. The benchmark does not show why Trivy leaves
  them out.
- **Grype on Red Hat, 20 wrong.** One cause: Red Hat's fix for a group of
  vim flaws names `vim-common` and `vim-enhanced` and leaves out
  `vim-minimal`, and Grype reports them on `vim-minimal`. Krino did the
  same until this benchmark.
- **Grype on Oracle Linux, 81 wrong.** It reports CVEs on packages for
  which Oracle's own fix is already installed.
- **Grype on SUSE, 31 wrong.** It reports CVEs that SUSE's definitions
  say the image does not have.
- **Trivy on SUSE.** Trivy names SUSE findings by SUSE's advisory, not by
  CVE. The benchmark turns each advisory into the CVEs SUSE says it
  fixes, for every scanner alike, so that Trivy is given credit for them.

## Krino's own misses and wrong answers

None in this run.

The run before it had five, all on Red Hat, and all from Red Hat's two
publications not agreeing with each other. Krino read Red Hat's
advisories and its VEX files, and the benchmark checks against Red Hat's
definitions (OVAL):

- **One CVE missed, on all three images.** CVE-2026-155100, in libsolv.
  Red Hat's definitions list it as affecting RHEL with no fix yet. Red
  Hat had published no VEX file for it, so Krino did not know of it.
- **Two CVEs reported on the RHEL 8 image that Red Hat's definitions say
  are not there.** CVE-2021-28861 and CVE-2026-4786 are flaws in Python.
  Red Hat's VEX files say the source packages `python-six`,
  `python-requests` and others are affected in RHEL 8. Its definitions
  name the packages of the Python 3.8 and 3.9 module streams, which the
  image does not have. The `python3-six` it does have is another build
  from a source of the same name.

Krino now [reads Red Hat's definitions as well](data-sources.md#red-hat-two-publications-read-together),
which closed all five.

## What the benchmark changed

The benchmark is run to find where Krino is wrong. Each extension of it
has found something.

**On Debian**, the first run had 5 missed and 9 wrong, all from one
cause: Krino read Debian's data from a republished copy that ran behind
the original. Krino now reads
[Debian's tracker itself](data-sources.md#debian-the-tracker-not-a-copy-of-it).

**On the other distributions**, the first runs found these, all fixed,
and described in
[the rules that came from the vendors' own answers](data-sources.md#rules-that-came-from-the-vendors-own-answers):

| Found on | What was wrong | Before | After |
|---|---|---|---|
| Ubuntu | Advisories Canonical had withdrawn were still reported | 26 reports on a current image that Canonical says are not problems | 1 |
| Ubuntu | A notice was reported beside the CVEs it is made of | 54 extra reports on an older image | 15, all for notices that name no CVE |
| Red Hat | An advisory was extended to packages Red Hat left out of it | 20 wrong on one image | 0 |
| SUSE | A fix published under a newer compiler's name was not applied to the shared runtime | 5 missed on one image | 0 |
| SUSE | One 19 MiB record was over Krino's limit for a record | Every SUSE scan stopped | Scans run |
| Red Hat | What is unfixed was read from one of Red Hat's two publications, which names source packages | 3 missed and 2 wrong on three images | 0 and 0 |
| Every image | A saved image named by a relative path was refused | `krino scan docker-archive:image.tar` failed | Works |

The benchmark's own script was wrong twice as well, both times against
another scanner, and was corrected before anything was published: it
counted Trivy's SUSE findings as nothing because they are named by
advisory, and it called a report wrong when a vendor that publishes only
its fixes had said nothing about that package.

## Each image

| Image | Release | Vendor lists | Krino | Trivy | Grype |
|---|---|---|---|---|---|
| debian 12 slim | Debian 12 | 108 | 108 | 108 | 107 |
| nginx 1.25 | Debian 12 | 564 | 564 | 556 | 563 |
| python 3.9 slim | Debian 13 | 247 | 247 | 247 | 247 |
| postgres 16 | Debian 13 | 163 | 163 | 163 | 163 |
| alpine 3.18.0 | Alpine 3.18 | 22 | 22 | 22 | 22 |
| alpine 3.20 | Alpine 3.20 | 1 | 1 | 1 | 1 |
| node 20 alpine | Alpine 3.23 | 46 | 46 | 46 | 46 |
| redis 7.0 alpine | Alpine 3.20 | 30 | 30 | 30 | 29 |
| ubuntu 22.04, January 2024 | Ubuntu 22.04 | 264 | 264 | 247 | 262 |
| ubuntu 22.04 | Ubuntu 22.04 | 58 | 58 | 41 | 56 |
| ubuntu 24.04 | Ubuntu 24.04 | 43 | 43 | 34 | 41 |
| ubi 9.4 | RHEL 9.4 | 760 | 760 | 758 | 746 |
| ubi 9 | RHEL 9.9 | 427 | 427 | 425 | 415 |
| ubi 8 | RHEL 8.10 | 478 | 478 | 476 | 467 |
| oraclelinux 9 | Oracle Linux 9.9 | 7 | 7 | 7 | 7 |
| almalinux 9.3 | AlmaLinux 9.3 | 344 | 344 | 341 | 344 |
| SLE BCI 15.6 | SLES 15 SP6 | 244 | 244 | 239 | 244 |
| SLE BCI 15.5 | SLES 15 SP5 | 229 | 229 | 228 | 229 |
| amazonlinux 2023.5 | Amazon Linux 2023 | 374 | 374 | 373 | 374 |

Each image is pinned to a digest in `bench/images.txt`, so a later run
measures the same bytes. Some are old on purpose: an image with nothing to
find proves little.

The full results, with every miss and wrong answer by name, are in
`bench/results/2026-12-24-all-distributions.json`. The two earlier runs,
of Debian and Alpine only, are kept beside it.

## Images that could not be judged

Three images were scanned and are in the results file, and are in no
total.

**Rocky Linux 9.3.** Rocky publishes no definitions. Its package manager
lists 432 CVEs as having fixes the image lacks, of which Krino reported
404, Grype 402 and Trivy 427. That list is not a fair judge: Rocky's
notices name old CVEs again on later builds. Its notice for curl
7.76.1-43 lists a CVE from 2022 that curl 7.76.1-14 fixed, and the image
has 7.76.1-26. Of the 28 Krino did not report, 25 are CVEs for which the
image already has the build Red Hat fixed them in, and for the other 3
Red Hat has no fix on record for any package in the image.

**openSUSE Leap 15.5.** openSUSE's definitions ask for packages signed
with one key, and no package in the official Leap image is signed with
it. Those definitions can never say "vulnerable" about that image, so
they are no answer. Krino reported 4 CVEs, each with a fix SUSE has
published and the image does not have; Trivy reported the same 4 and
Grype none.

**Debian 11.** It is past its end of life, and Debian's tracker no longer
says anything about it. Trivy reported 228, Grype 111 and Krino none.
None of those can be called right or wrong here. Krino does say plainly
that the release stopped receiving security fixes on 31 August 2026,
which is the finding that matters for that image.

## Reports the vendor has no answer for

Some reports are for a CVE the vendor's data says nothing about. They are
counted for nobody.

| | Debian and Alpine | Red Hat, Ubuntu, SUSE, Oracle, AlmaLinux |
|---|---|---|
| Krino | 0 | 475 |
| Trivy | 0 | 72 |
| Grype | 26 | 683 |

Nearly all of Krino's 475 are on the AlmaLinux image (472). AlmaLinux
publishes its fixes only. For a flaw with no fix yet, Krino and Grype
report what Red Hat says about the same package in RHEL, and AlmaLinux
has no statement to check that against. Grype's are on AlmaLinux (460)
and SUSE (220).

## Speed

Time to scan one image that is already on the machine, with each
scanner's data already downloaded:

| | Fastest image | Typical | Slowest image |
|---|---|---|---|
| Trivy | 0.1 s | 0.2 s | 0.5 s |
| Krino | 0.4 s | 0.9 s | 3.0 s |
| Grype | 1.9 s | 3.2 s | 4.2 s |

Krino used to be the slowest of the three on every image, taking up to
10.6 seconds. Four things made it slow, and none of them was the
matching itself:

| What took the time | On one image | What was done |
|---|---|---|
| Reading every file for credentials, with about 30 patterns tried on every line | 4.5 s | A pattern is tried on a line only if a word it needs is there |
| Reading a whole advisory archive on every scan, for the few packages an image has | 3.5 s | Krino keeps a list of which record is about which package, and reads only those |
| Compressing every layer of a saved image to give it a registry digest | 0.9 s | A saved image is named by its image ID, which needs no work |
| Reading the whole of Debian's tracker, and all of the EPSS scores | 1.7 s | The tracker is kept so that one package's part can be read; the scores are parsed more plainly |

Four images measured before and after went from between 3.1 and 10.9
seconds to between 0.9 and 2.5, and find the same things: every finding
was compared before and after. Trivy is still the faster. It matches packages and does nothing else, while a Krino scan
also reads every file for credentials and signs of harm and looks inside
application archives. Details are in
[reading only what an image needs](data-sources.md#reading-only-what-an-image-needs).

## How it decides who is right

Nothing in the benchmark uses Krino's code or Krino's data.

- What is installed is asked of the image's own package manager.
- What is vulnerable is the vendor's own data: Debian's security tracker,
  Alpine's security database, the definitions Red Hat, Canonical, SUSE,
  Oracle and AlmaLinux publish, and Amazon's own repositories.
- Whether an installed version is older than a fix is asked of the
  vendor's own tool, `dpkg`, `apk` or `rpm`, running inside the image.

A scanner's report is **right** when the vendor says the image is
vulnerable to that CVE (for Debian and Alpine: in that package), and
**wrong** when the vendor says the installed version is fixed or was
never affected.

The vendors' definitions are evaluated by a small reader written for the
benchmark, because the standard one, OpenSCAP, fails on Canonical's files
and misreads the signatures on Red Hat's newer packages. Where OpenSCAP
does work, the two were compared: on three Red Hat images, 99,016
definitions in all, they agreed on every one. The method, and how to run
that comparison, are in [the benchmark's notes](../bench/README.md).

## What this does not show

- **It is not proof that the vendor is right.** It measures agreement
  with the vendor.
- **Only operating system packages.** Libraries from Python, Java, Node
  and Go have no vendor whose answer settles the question, so they are
  not measured. On one Node image Krino, Trivy and Grype reported the
  same 59 vulnerabilities in Node packages; that is agreement between
  scanners, and not a check against anything.
- **For Red Hat, Ubuntu and the others, CVE by CVE.** A scanner that
  reports the right CVE on the wrong package is counted right there.
  Debian and Alpine are judged package by package.
- **For Alpine, AlmaLinux, Oracle and Amazon, only vulnerabilities with a
  fix.** Those vendors list fixes. A vulnerability with no fix yet is not
  in their answer.
- **Not the kernel.** An image has no kernel running, and Canonical's
  kernel definitions ask about the running one. They are left out.
- **Few images of some distributions.** One each for Oracle, AlmaLinux
  and Amazon, and the Oracle image had only 7 CVEs to find.
- **Twenty-two images, one day.** It is a sample.
- **Whether a vulnerability matters.** This counts what is present. Which
  of them needs fixing is the rest of what Krino does, and no benchmark
  here measures that.
