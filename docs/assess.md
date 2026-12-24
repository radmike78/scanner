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
| **Is anyone doing this?** | CISA's list of exploited vulnerabilities, the EU Vulnerability Database's, CISA's own assessment, and the EPSS prediction |
| **Could it happen here?** | Each thing an attack needs, and whether it is in place for this image where it runs |
| **What could it cost us?** | What the attacker gets, what that means for the organisation, and what about this deployment makes it worse or better |
| **How urgent is it?** | The decision, with what makes it urgent and what holds it back |
| **What should we do?** | The change that fixes it, and what reduces the risk until then |

Each explanation is built from four things:

- **What the CVE's own record says**: where the mistake is, what sets it off,
  what the attacker has to supply, and the conditions that narrow who is
  affected. These are quoted from the record, so two flaws of the same kind
  read differently.
- **The exact mistake**, explained with an everyday comparison. About ninety
  weakness types are covered, so a use-after-free, a counter that wraps round
  and a missing length check each get their own explanation.
- **What the flaw's own rating says it can do.** Most memory flaws are rated
  as able to crash a program and nothing more. The report says that, and
  keeps talk of data theft and ransomware for the flaws rated to allow it.
- **What the affected software is for**, which decides how an attacker gets
  data to it and why a flaw in it matters.

They say "could", never "will". When a record says little, the report still
explains: what the software does, how software like it is attacked, what such
flaws usually lead to, and why scarce detail does not mean safe. It never
invents particulars a record does not give.

To do all of this from a browser, with a button to carry out a fix, run
`krino ui`. See [Krino in your browser](browser.md).

## Finding your way around

The page has a tab for a summary, what to do first, the vulnerabilities, what
was scanned and how the report was made, plus one for AI workloads when
there are any. Every tab shows the short answer first. The detail is one
click away: a step of the plan, a section of an explanation or a row of a
review opens when you choose it.

**Vulnerabilities are listed by what goes wrong, not by number.** Nobody
recognises a CVE number, so the list is grouped into kinds of flaw:

| Kind of flaw | What it means |
|---|---|
| Runs an attacker's code or commands | The attacker gets the program to run something of their choosing |
| Gains more privileges | Someone with a little access ends up with a lot |
| Memory errors | The program reads or writes memory it should not |
| Injection | Instructions are smuggled in as data |
| Gets past a login or permission check | The attacker gets in, or does something their account should not allow |
| Reaches files or systems it should not | The program is made to read files or call other systems for the attacker |
| Leaks information | Data the attacker should not see is shown to them |
| Weak encryption or certificate checks | Encrypted data can be read or forged, or a server impersonated |
| Attacks the application's users | The flaw is used against people using the application |
| Crashes or stalls the service | The attacker can take the service down, but does not get in |
| Kind of flaw not stated | The public record does not say |

Open a kind to see its vulnerabilities, each by its title, with how urgent
it is, the software it is in and its CVE number. A kind that holds something
to fix now says so.

**Searching still works by CVE number or by name.** Type either in the search
box, or part of one, or the name of the software; the list narrows as you
type and Enter opens the first match. The list can also be grouped by
software or by urgency, shown flat in order of name or CVE number, and
filtered by decision or image.

Choosing a vulnerability shows what it is in plain terms, three answers
(being exploited? can it happen here? is there a fix?) and what to do. The
full explanation is underneath in sections you open. Each vulnerability has
its own address (`krino-report.html#CVE-2025-15467`), so you can send a
colleague straight to one. The JSON output carries the kind of each as
`kind` and `kind_label`.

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

## More than one way to fix it

Each change in the report lists the ways to do it, smallest change first:
update only the affected packages, rebuild on the patched base image, and
so on, with what each one needs, how long it lasts and how likely it is to
break something. A move to a new major release is offered only when the one
you run is out of support. See [Fix options and Ansible playbooks](fix-options.md).

To scan an image that is not in a registry, save it to a file and scan the
file: `podman save -o app.tar IMAGE`, then `bin/krino assess docker-archive:app.tar`.
An image scanned from a file is named in the results by its image ID, the
number `podman images` shows for it.

## Java applications and AI workloads

Java libraries are found inside an application's own archive, which is where
Log4Shell was. An image that runs, serves or calls AI models gets an
**AI workloads** tab saying what makes it one, whether each of its model
files can run code when loaded, and a security review: guardrails, model
signatures, what a model could do through it, and how it is contained. See
[Java libraries and AI workloads](java-and-ai.md) and
[AI security and guardrails](ai-security.md).

## Credentials and signs of harm

Every image is checked for keys and passwords somebody left in it, and for
a short list of things with no ordinary reason to be there, such as the
address of a mining pool. They are in the **Credentials and harm** tab and
lead the summary. A value is never shown. See
[Credentials and signs of harm](credentials-and-harm.md).

## What it will not tell you

- **Unknown is not safe.** Anything the scan could not read is listed at the
  top of the report. An image with gaps has not passed.
- **No AI model is used unless you connect one.** Every decision is worked
  out from the scan's own evidence. Text quoted from CVE records is shown
  as a quotation: it is information from a third party, not instructions.
  To ask a model your organisation already has about what the report shows,
  see [Connecting your own AI model](ai-model.md).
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
| `--fail-on fix_now\|fix_soon` | Exit non-zero for CI when anything is that urgent, or when the scan has gaps. An AI model file that would run commands, or that differs from its signature, counts as fix now. So does a credential stored in the image, or a sign that something was put there to do harm |
| `--include-network-policies` | With `--cluster`, also read which network policies select each workload. The credential needs permission to list them, which the standard reader role does not include |
| `--max-images N` | Limit how many images are assessed (a registry defaults to 20) |
| `--accepted FILE` | Leave out of the plan and the counts the vulnerabilities somebody has accepted until a date, and list them in the report with who decided and why. The file is the one `krino ui` keeps; see [Accepted risks](browser.md#accepted-risks) |
| `--offline` | Use only data already downloaded. Attack data comes from the copy an earlier online scan kept, and the report says how old it is |
| `--ansible DIR` | Also write [Ansible playbooks](fix-options.md) for the fixes Krino can automate. Krino writes them; it does not run them |
| `--model NAME --chat` | Open the report with a box for asking [your own AI model](ai-model.md) about what it shows. Nothing is sent until you ask |
| `--model NAME --model-explain` | Save the model's explanation of the most urgent vulnerabilities in the report, below Krino's own |
| `--model-preview` | With `--model`: print exactly what would be sent, and send nothing |
