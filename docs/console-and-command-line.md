# The console and the command line

Krino has two ways in: the console in your browser (`krino ui`) and the
command line. They are two ways to the same things, not two products.
Accepted risks, where alerts go, scans that repeat, the settings and the
record of who did what are each kept in one place, and both ways read and
write that place. Something set up in the console is there at the
terminal, and the other way round.

This page lists each task both ways. A test in the repository
(`cmd/krino/parity_test.go`) fails when the console gains something this
page does not give a command for.

## Scan

| Task | In the console | From the command line |
|---|---|---|
| Scan an image | Scans: type its name, press Scan | `krino assess IMAGE` |
| Scan everything in a cluster or registry | Scans: pick it, press Scan it | `krino assess --cluster NAME`, `krino assess --registry NAME` |
| Choose the build of a multi-platform image | Scans, More options: Which build of the image | `krino assess IMAGE --platform linux/arm64` |
| Say how much it matters | Scans, More options: How much this matters | `krino assess IMAGE --mission high` |
| Limit how many images are scanned | Scans, More options: Scan at most this many images | `krino assess --registry NAME --max-images 50` |
| Leave namespaces out of a cluster scan | Scans, More options: Namespaces to leave out | `krino assess --cluster NAME --skip-namespace kube-system` |
| Scan again every day or week | Scans: How often | `krino ui repeat add IMAGE --every week` |
| See and stop the scans that repeat | Scans: Scans that repeat | `krino ui repeat list`, `krino ui repeat remove ID` |
| Stop a scan that is running | Scans: Cancel | Ctrl-C |
| List the scans that were made | Scans; Download this list | `krino ui scans`, `krino ui scans --format csv` |

## Read and hand over

| Task | In the console | From the command line |
|---|---|---|
| Read the explained report | Open report | `krino assess IMAGE` writes `krino-report.html` |
| Ask your own AI model about it | The question box in the report | `krino assess IMAGE --model NAME --chat` |
| Findings for Excel, as CSV or as SARIF | Download | `krino report --bundle FILE --format xlsx`, `csv`, `sarif` |
| Everything the scan recorded | Download: Everything the scan recorded | `krino assess IMAGE --output FILE` |
| A bill of materials | Download: What is installed | `krino bom --bundle FILE --format cyclonedx`, `spdx` |
| Papers for auditors | Download: Papers for auditors | `krino evidence --bundle FILE --out DIR` |
| What the papers need to know about you | Administration, Settings: Papers for auditors | `krino ui papers set --fedramp-class c --product NAME` |
| Your own evaluations, for the papers | Administration, Settings: Your evaluations | `krino ui papers evaluations FILE` |
| When you became aware of exploitation | Administration, Settings: When you became aware | `krino ui papers aware CVE-ID WHEN` |

The bundle a console scan wrote is in the directory `krino ui scans`
prints, so every command above that takes `--bundle` works on a scan the
console made.

## Fix

| Task | In the console | From the command line |
|---|---|---|
| See which fixes Krino can carry out | The report: each fix says so | `krino fix IMAGE` |
| Carry out a fix | The report: Fix this now | `krino fix IMAGE --step N` |
| Get the playbook to run yourself | The report: the playbook link | `krino assess IMAGE --ansible DIR`, or `krino fix IMAGE --keep DIR` |

A fix builds a new image beside the one you have and scans it again.
Nothing is published and nothing is deployed, either way in.

## Decide and tell

| Task | In the console | From the command line |
|---|---|---|
| Accept a risk until a date | Administration, Accepted risks | `krino accept add --vulnerability ID --reason WHY --owner WHO --until DATE` |
| See and end accepted risks | Administration, Accepted risks | `krino accept list`, `krino accept remove ID` |
| Tell a channel, or open tickets | Administration, Alerts and tickets | `krino alert add NAME --kind slack ...` |
| Try an alert, or remove it | Administration, Alerts and tickets: Test, Remove | `krino alert test NAME`, `krino alert remove NAME` |
| Send the alerts after a scan | Done by the console for every scan | `krino assess IMAGE --alert` |

## Set up

| Task | In the console | From the command line |
|---|---|---|
| Connect a cluster, a registry or a repository | Administration, Integrations | `krino integrate add KIND NAME ...` |
| Check or remove a connection | Administration, Integrations: Check, Remove | `krino integrate check NAME`, `krino integrate remove NAME` |
| Let a person sign in | Administration, People | `krino ui user add NAME --role ROLE` |
| Change what a person may do | Administration, People | `krino ui user role NAME ROLE`, `krino ui user allow NAME PERMISSION` |
| Turn a person off, or remove them | Administration, People | `krino ui user disable NAME`, `krino ui user remove NAME` |
| Change a password | Change your password | `krino ui user password NAME` |
| Make, change or remove a role | Administration, Roles | `krino ui role add NAME --allow PERMISSION`, `krino ui role change NAME`, `krino ui role remove NAME` |
| Make, change or remove a group | Administration, Groups | `krino ui group add NAME --role ROLE`, `krino ui group change NAME`, `krino ui group remove NAME` |
| Follow groups in your directory | Administration, Groups: Import | `krino ui group add NAME --follow PROVIDER=GROUP` |
| Set up sign-in with an identity provider | Administration, Identity providers | `krino ui provider add NAME --type TYPE` |
| Check or remove an identity provider | Administration, Identity providers | `krino ui provider check NAME`, `krino ui provider remove NAME` |
| Sign-in settings | Administration, Settings | `krino ui settings set --idle-minutes 30` |
| Who did what | Activity; Download | `krino ui activity`, `krino ui activity --format csv` |

Group membership from a directory is refreshed by the console while it
runs, as often as the settings say (`--sync-minutes`). The Sync now
button asks for a refresh at once. There is nothing to refresh from a
terminal when no console is running: membership is read when a person
signs in.

## Only on the command line

These are for pipelines and for services, where there is no person at a
page, and for changes to an application's own source.

| Command | What it is for |
|---|---|
| `krino fix-libraries --bundle FILE --repository NAME`, or `--dir DIR` | Update libraries where the application is built from, as a pull request or in a directory. The repository is connected once, in the console or with `krino integrate add github` |
| `krino scan IMAGE --format sarif` | Findings for a pipeline, without the explanation |
| `krino triage`, `krino plan --fail-on` | Stop a pipeline on what was found |
| `krino admit`, `krino operator` | Services that run in a cluster |
| `krino autofix`, `krino rebase`, `krino verify` | Propose and test a newer base image, in a pipeline |
| `krino plan --import REPORT` | Reconcile Krino's findings with another scanner's report |
| `krino provenance` | Check an image's signature against a signer you name |
| `krino feeds`, `krino reeval`, `krino urgent` | Refresh the vulnerability data and re-judge kept scans |

## Only in the console

Signing in, and reading a report with other people who each see only what
their role allows. A scan made at the terminal belongs to whoever ran it.
