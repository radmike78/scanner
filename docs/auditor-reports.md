# Papers for auditors and regulators

A scan finds vulnerabilities. An auditor or a regulator wants them on
paper, in their own format, with dates. `krino evidence` writes those
papers from a scan:

```
bin/krino assess IMAGE --output scan.json
bin/krino evidence --bundle scan.json --out papers --history krino-history.json
```

| Folder | What is in it | Who it is for |
|---|---|---|
| `fedramp/` | A vulnerability report in FedRAMP's published JSON formats, and the same for people to read | A cloud provider holding or seeking a FedRAMP certification |
| `eu-cra/` | Drafts of the notices the EU Cyber Resilience Act requires for an exploited vulnerability | A manufacturer selling a product with software in the European Union |
| `pci-dss/` | What the scan shows for each PCI DSS requirement it bears on | An organisation preparing for a PCI DSS assessment |

## What Krino does and does not do

- **It writes drafts. It sends nothing.** Not to FedRAMP, ENISA, a national
  authority or an assessor. A person completes each paper and sends it.
- **It fills in what a scan can know**: what was found, in which software,
  when it was first found, what public sources say about it, and whether a
  fix is published.
- **It leaves empty what only you can decide**, and marks it: how much harm
  a flaw could do to your customers, whether it can be reached, when you
  became aware. None of these frameworks accepts a scanner's word for
  them.
- **The papers are private.** They are written so that only the person who
  ran the command can read them.

## From the console

In `krino ui`, each finished scan has a **Download** menu. **Papers for
auditors** gives the same pack as a zip file, to anyone allowed to
download reports.

The console keeps the history itself, as each scan finishes, so the dates
are right without anyone managing a file. The pack covers the 31 days up
to the scan, and takes its accepted risks from the console's own list.

What only you know goes in once, under **Administration**, **Settings**,
**Papers for auditors**, by anyone allowed to change settings:

| Setting | What it does |
|---|---|
| FedRAMP class | B, C or D. Without it nothing is measured against a timeframe |
| Address of your FedRAMP package overview | Written into each FedRAMP report |
| Product name and version | Used in the European drafts in place of the image's name |
| Your evaluations | Fill in `evaluations-to-fill-in.json` from a pack and bring it back with **Filled-in file**. Lines you leave empty stay unevaluated |
| When you became aware of exploitation | For the European notices: the vulnerability and the moment you learned it is being exploited in your product. Their deadlines count from then |

Every pack downloaded after that uses them. Bringing in a new file of
evaluations replaces the one before. An evaluation dated after a scan is
left out of that scan's pack: it was not known then. The same goes for a
time you became aware.

From a terminal the same settings are `krino ui papers`:

```
bin/krino ui papers set --fedramp-class c --product "Shop Web"
bin/krino ui papers evaluations filled-in.json
bin/krino ui papers aware CVE-2025-27363 2026-12-23T20:00:00Z
```

`krino evidence` uses what is saved there unless its own options say
otherwise, and says that it did. `--no-saved` leaves it out.

## What is in the pack

Besides the papers for each framework, the pack has a folder
`bill-of-materials/` with everything the scan found installed, as
CycloneDX 1.6 and as SPDX 2.3. The Cyber Resilience Act asks a
manufacturer to keep one, and an assessor may ask what the findings were
measured against. See [A software bill of materials](bill-of-materials.md).

## Keep the history file

`--history FILE` is a small file Krino keeps between runs. It holds when
each vulnerability was first found, and when a later scan of the same
image stopped finding it. Without it, every vulnerability is dated from
the scan in front of you, and nothing can be shown as fixed.

Give the same file every time. Krino creates it on the first run.

## FedRAMP

Written against the FedRAMP Consolidated Rules for 2026, release CR26.v33
(3 December 2026), and the report formats dated 2026-06-24.

| File | The rule it serves |
|---|---|
| `vulnerability-detail-report.json` | VER-RPT-VDT: each vulnerability that is not accepted |
| `accepted-vulnerability-info.json` | VER-RPT-AVI: each accepted vulnerability, with why |
| `historical-ver-activity.json` | VER-TFR-MRH: everything open now, for automated retrieval |
| `monthly-report.md` | VER-TFR-MHR: the same, for people, at least monthly |
| `evaluations-to-fill-in.json` | A sheet for your evaluations |

FedRAMP asks the provider to evaluate each vulnerability: is it likely
exploitable, is it reachable from the internet, and how badly could it
affect an agency (a rating from N0 to N5). Krino does not decide these.
The sheet lists each vulnerability with what public sources say. Fill in
the ones you have evaluated and give the file back:

```json
{
  "KRN-003EC642846A": {
    "evaluated_at": "2026-12-24T02:00:00Z",
    "likely_exploitable": true,
    "internet_reachable": true,
    "rating": 4,
    "potential_agency_impact": "Disruption for one agency.",
    "note": ""
  }
}
```

```
bin/krino evidence --bundle scan.json --out papers --history krino-history.json \
    --evaluations my-evaluations.json --fedramp-class c \
    --fedramp-package-uri https://provider.example/fedramp/overview
```

With your class (`b`, `c` or `d`) the report works out the dates the rules
point to:

- **Before evaluation**: evaluate within 7, 5 or 2 days of detection
  (VER-TFR-EVU).
- **After evaluation**: reduce the vulnerability within the time the table
  in VDR-TFR-PVR gives for its rating, counted from the evaluation. For a
  Class C provider that runs from 2 days, for a likely exploitable,
  internet-reachable vulnerability rated N5, to 192 days.
- **After 192 days** a vulnerability must be categorised as accepted
  (VER-TFR-MAV). Krino says which have passed that point. It does not move
  them: accepting a risk is a decision for a person.

A vulnerability someone has [accepted until a date](browser.md) goes in the
accepted list, with the reason, the owner and the end date. Give the file
with `--accepted`.

What a later scan of the same image no longer finds is reported as
Remediated. Fully Mitigated, Partially Mitigated and False Positive are
yours to record, as `"disposition"` in the evaluations file.

Class A has no table of timeframes, and Krino does not offer it.

## EU Cyber Resilience Act

Regulation (EU) 2024/2847, Article 14. The reporting duty has applied
since 11 September 2026. Fields follow ENISA's Single Reporting Platform
glossary, version 1.8 (21 December 2026).

The platform is a web form. It has no upload and no API, so the draft is
laid out field by field, to copy across. Each field that only you can
answer is marked **FOR YOU TO FILL IN**.

Krino writes a draft for each vulnerability that CISA or the EU
Vulnerability Database lists as exploited. Read this before using one:

- **A scan result is not a duty to report.** The duty is about a
  vulnerability in your product that is being actively exploited.
- **A listing is a reason to assess at once. It is not awareness.** The
  Commission's guidance says a manufacturer is aware when, after an
  initial assessment, it has a reasonable degree of certainty that the
  vulnerability in its product is being exploited. Nothing official says
  that a listing by CISA or in the EU database is that.
- **A component flaw that cannot be exploited in your product is not
  reportable**, though you may report it voluntarily.
- **The clock runs from when you became aware.** Tell Krino that time and
  it works out the deadlines: 24 hours for the early warning, 72 hours for
  the notification, and 14 days after a fix or mitigation is available for
  the final report.

```
bin/krino evidence --bundle scan.json --out papers \
    --product "Shop Web" --product-version 4.2 \
    --aware CVE-2025-27363=2026-12-23T20:00:00Z
```

Without `--product`, the draft uses the image's name and says so. A time
recorded in the console, or with `krino ui papers aware`, is used without
`--aware`.

## PCI DSS

Written to PCI DSS v4.0.1. For each requirement it bears on, the paper
says what the scan shows and what an assessor will also want:

| Requirement | What the scan gives |
|---|---|
| 6.3.1 | The vulnerabilities found, with the ratings of the scanner's sources, and the sources used |
| 6.3.2 | The software components found in each image |
| 6.3.3 | Critical vulnerabilities with a fix published and not taken, and how long since Krino first found each |
| 11.3.1 | A dated scan, what is open, what an earlier scan found that this one does not, and how current the data was |
| 11.3.1.1 to 11.3.1.3 | Counts and dates to set beside your own risk analysis and change records |
| 8.6.2 | Credentials left in images |
| 5.2 and 5.3 | Signs of harm in images. This is not anti-malware |

It is evidence to bring to an assessment. It does not say that any
requirement is met.

- **The ratings are not your ranking.** PCI DSS asks for your own risk
  ranking and does not require you to take a source's rating as yours.
- **The summaries of the requirements are in Krino's words.** Check each
  against your copy of the standard.
- **It cannot be used for external scans (11.3.2).** Those must be done by
  an Approved Scanning Vendor, and Krino is not one.
- **It covers images.** PCI DSS scans are of systems in scope. An image
  scan does not cover hosts, networks, or what changed after a container
  started.

## What has been tested

- The three FedRAMP JSON files were generated from a real scan of an
  `nginx` image with 981 vulnerabilities, with and without evaluations and
  an accepted risk, and checked with a JSON Schema validator against the
  schemas FedRAMP publishes. All three were valid.
- The timeframes in the code are checked, cell by cell, against the table
  in FedRAMP's published rules file.
- Nothing has been submitted to FedRAMP, to ENISA's platform or to an
  assessor. Whether a reviewer there accepts the papers as they are is not
  something a test here can show.

## What changes

These rules move. FedRAMP has revised its rules many times in 2026, and
ENISA's field list is at version 1.8 three months after launch. Each paper
names the version it was written against. Check that it is still current
before you rely on it.

## Not here yet

- **FedRAMP's Key Security Indicators.** Krino's scans bear on a few of
  them, such as monitoring third-party software for vulnerabilities. It
  does not write that evidence yet.
- **Severe incidents** under the Cyber Resilience Act. Krino drafts the
  notices for exploited vulnerabilities only.
