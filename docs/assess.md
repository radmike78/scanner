# Assess: scan and explain in one command

`krino assess` scans what you name, decides what matters, and explains every
vulnerability in plain language. It is the place to start.

```sh
krino assess registry.access.redhat.com/ubi9/ubi:9.4     # one image
krino assess web:1.4 api:2.0 worker:2.0                  # several images
krino assess --registry harbor                           # the images in a registry
krino assess --cluster prod                              # everything running in a cluster
```

It prints a short summary and writes the full report to `krino-report.html`:
one page you can open in any browser, send to a colleague, or print. The page
loads nothing from the network, so it opens the same on a disconnected system.

`--registry` and `--cluster` take the name of an integration. Add one with
`krino integrate add`; see [integrations](integrations.md). Krino only reads.
It never grants itself access: `krino integrate grant NAME` prints the
read-only permissions for an administrator to apply.

## What the report explains

The report is written for people who are not security specialists. For each
vulnerability, once, however many packages and images carry it:

| Section | What it says |
|---|---|
| **In plain terms** | One sentence: who could do what, and what they would need |
| **What is the weakness?** | What the affected software is, the kind of mistake in everyday terms, and the official description, quoted |
| **How an attacker would use it** | The attack one stage at a time: how they find you, how they get in, how they set the flaw off, and what they do next |
| **Is anyone doing this?** | CISA's list of exploited vulnerabilities, CISA's own assessment, and the EPSS prediction |
| **Could it happen here?** | Each thing an attack needs, and whether it is in place for this image where it runs |
| **What could it cost us?** | What the attacker gets, what that means for the organisation, and what about this deployment makes it worse or better |
| **How urgent is it?** | The decision, with what makes it urgent and what holds it back |
| **What should we do?** | The change that fixes it, and what reduces the risk until then |

The explanations combine the published record for the CVE with what is known
about that kind of flaw and how attackers use it. They say "could", never
"will". Where nothing is published about how a flaw works, the report says so
and does not invent an attack.

## Finding your way around

The page has five tabs: a summary, what to do first, the vulnerabilities, what
was scanned, and how the report was made.

The vulnerabilities tab shows a list on one side and a single vulnerability on
the other, so you read one at a time. The list can be searched, filtered by
decision or image, and sorted by urgency, newest CVE, CVE number or package.
The search box at the top of every tab finds a CVE from anywhere. Each
vulnerability has its own address (`krino-report.html#CVE-2025-15467`), so
you can send a colleague straight to one.

## The five decisions

Every vulnerability lands in one of five groups. These are the answer to "do
we need to fix this, and how soon".

| Decision | Meaning |
|---|---|
| **Fix now** | Do not wait for the next release cycle |
| **Fix soon** | Fix ahead of your normal update schedule |
| **Fix in a routine update** | A fix exists; pick it up in your next ordinary update |
| **Watch** | No fix is published and nothing is urgent; Krino raises it if that changes |
| **No action needed here** | The flaw is present but cannot be used where it runs |

Each decision shows its reasons on both sides: what makes it urgent and what
holds it back. The decisions follow CISA's public method (SSVC), with one
addition: anything on CISA's exploited list, or judged likely to be attacked
within the month, is **Fix now** whatever the table says. The method's inputs
are listed under each vulnerability for anyone who wants to check them.

Where it runs changes the answer. The same image is judged differently when it
is exposed to the internet, runs privileged, or belongs to a workload you have
marked as important. `--cluster` reads that from the cluster. For images named
on the command line, pass `--k8s FILE` with exported objects, and `--mission`
to say how much the workloads matter.

## What to do first

The report opens with a short list of changes, in order. One change usually
closes many vulnerabilities: rebuilding on a patched base image often removes
most of them at once. Operating-system fixes come from the vendor for the
release line the image already uses, so taking them is an update within that
line and not a move to a new major release.

## What it will not tell you

- **Unknown is not safe.** Anything the scan could not read is listed at the
  top of the report. An image with gaps has not passed.
- **No AI model is used.** Every sentence is assembled from the scan's own
  evidence. Text quoted from CVE records is shown as a quotation: it is
  information from a third party, not instructions.
- **Whether vulnerable code actually runs** is unknown without a runtime
  sensor, which is not built yet. The report says "not yet known" where that
  matters.

## Useful options

| Option | Effect |
|---|---|
| `--report FILE` | Where to write the page (default `krino-report.html`; empty to skip) |
| `--format json` | Print the whole report as JSON instead of the summary |
| `--output FILE` | Also write the scan bundle, for `krino plan`, `brief` and `verify` |
| `--mission low\|medium\|high` | How much these workloads matter when nothing says |
| `--top N` | How many fixes and vulnerabilities the printed summary explains |
| `--fail-on fix_now\|fix_soon` | Exit non-zero for CI when anything is that urgent, or when the scan has gaps |
| `--max-images N` | Limit how many images are assessed (a registry defaults to 20) |
| `--offline` | Use only advisory data already downloaded |
