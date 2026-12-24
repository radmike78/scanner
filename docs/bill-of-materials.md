# A software bill of materials

A software bill of materials is a list of everything that is installed in
an image: each package, its version, and where it came from. Customers
ask suppliers for one, some contracts and regulations require one, and
other security tools read them.

Krino writes one from a scan, in the two formats in general use:

| Format | Version | File |
|---|---|---|
| CycloneDX | 1.6, JSON | `…cdx.json` |
| SPDX | 2.3, JSON | `…spdx.json` |

Nothing extra is installed, and the image is not read again: the list is
made from what the scan already recorded.

## From the console

Next to a finished scan, choose **Download**, then **What is installed,
as CycloneDX** or **What is installed, as SPDX**.

The same two files are inside the [papers for auditors](auditor-reports.md),
in the folder `bill-of-materials/`.

## From a terminal

```sh
bin/krino scan registry.example.com/shop/api:1.4 --format json --output scan.json
bin/krino bom --bundle scan.json                                   # CycloneDX, printed
bin/krino bom --bundle scan.json --format spdx --output api.spdx.json
```

`krino bom` needs no network. It works on any saved scan, of one image or
of many.

## What is in it

- **The image**: its name, its digest, its operating system and
  architecture.
- **Every package the scan found**: operating system packages (deb, rpm,
  apk), and libraries for Python, Node.js, Java and Go.
- **Language runtimes that no package manager installed**: Node.js,
  Python and Java unpacked under `/usr/local` or `/opt`, as the official
  images do it, and a Go toolchain. Each is found by the file in which the
  runtime states its own version, and is listed as a platform.
- **A package URL for each**, the standard name other tools look packages
  up by. For an operating system package it carries the distribution, the
  release and the source package it was built from, because that is what
  a reader needs to find the distribution's own advisories.
- **Where each was found** in the image, and the licence the package
  declares where it declares one.

Three things to know:

- **It lists what is installed. It says nothing about vulnerabilities.**
  The scan's report does that.
- **A library that an operating system package installed is listed once,
  as that package.** `python3-requests` from Red Hat and the `requests`
  library inside it are the same files. Listing both would have every
  reader judge the library by upstream's advisories, when Red Hat patches
  it without changing the upstream version.
- **Licences are quoted, not asserted.** A package's own words for its
  licence ("ASL 2.0") are not always an expression SPDX accepts, so in
  SPDX they are given as a comment and the licence fields say
  `NOASSERTION`.

The same scan always gives the same file, byte for byte.

## How it was checked

- **Against the published schemas.** Bills of materials for a Debian, a
  Red Hat and an Alpine image were validated against CycloneDX's
  `bom-1.6.schema.json` and SPDX's 2.3 JSON schema. All were valid.
- **By having another scanner read them.** Grype was given the image, and
  then given only Krino's bill of materials for it, in each format:

  | Image | Grype, scanning the image | Grype, reading Krino's list |
  |---|---|---|
  | nginx 1.25 (Debian 12) | 948 | 948, the same ones |
  | ubi 9.4 (Red Hat) | 1,172 | 1,172, the same ones |
  | node 20 (Alpine) | 185 in packages | 155 of them |

  For the Node image the 30 that differ are ones Grype finds by guessing
  a product name for a package and searching the US National
  Vulnerability Database with it. That guess is Grype's own and is made
  when it reads an image, not a list. Grype also reports 46 for the
  `node` program itself, which it recognises from the binary. Krino lists
  that runtime too, and says whether its release line is still supported,
  but does not look up its vulnerabilities one by one: see
  [Language runtimes](scanning.md#language-runtimes).

## What it does not do

- **Trivy reads these files but finds less from them.** It takes the
  release from the package URL, but learns which source a package was
  built from only from fields Trivy itself writes. From Krino's list it
  matches by the package's own name, and does not recognise Red Hat's
  packages. Grype needs nothing of the kind.
- **No programs outside a package manager.** A binary copied into an
  image, such as the `node` or `python` executable of an official image,
  is not listed. Krino reads what package managers and language tools
  recorded.
- **No relationships between packages.** Every package is listed as part
  of the image. Which package needs which is not recorded.
- **It is not signed.** If you need to prove where a bill of materials
  came from, sign the file with your own key.
