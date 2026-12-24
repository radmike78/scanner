# Krino in your browser

`krino ui` is Krino with a page in front of it. You name something to scan,
read what was found in plain language, and press a button to carry out a
fix.

```sh
krino ui
```

It prints an address. Open it in a browser on the same machine.

It is the same scan and the same report as [`krino assess`](assess.md), and
the same fixes as [`--ansible`](fix-options.md). Nothing about how Krino
decides changes.

## What you can do

| On the page | What happens |
|---|---|
| Type an image name and press **Scan** | Krino pulls the image, scans it and lists it under Scans with what it found |
| Choose a cluster or registry | Krino scans every image in it. An administrator connects each one once, with `krino integrate add`; the page only offers what has been connected |
| **More options**, under the Scan button | The choices `krino assess` takes on the command line: which build of an image made for several kinds of machine, how much it matters to your organisation, how many images to scan at most, and which namespaces of a cluster to leave out. Closed unless you open it |
| **Open report** | The full explained report: summary, what to do first, vulnerabilities grouped by kind of flaw, AI workloads |
| **Download**, beside a finished scan | The report as a web page, the findings for Excel or as CSV or SARIF, everything the scan recorded, [what is installed](bill-of-materials.md) as a CycloneDX or SPDX bill of materials, or [papers for auditors](auditor-reports.md): a FedRAMP vulnerability report, EU Cyber Resilience Act drafts and PCI DSS evidence |
| **Fix this now**, on a step of the plan | After you confirm, Krino builds an updated copy of the image, scans the copy to prove the fix, and tells you what it closed |
| **Update libraries**, beside the scan of an image with a library that has a fix | Shows what would change where the application is built from, and proposes it as a pull request when you ask. See [Library updates](#library-updates) |
| Choose **Now, and again every day** (or week) before scanning | Krino scans it again by itself. See [Scans that repeat](#scans-that-repeat) |
| **Administration**, **Alerts and tickets** | Tell a Slack or Teams channel, or open Jira or ServiceNow tickets, when a scan finds something that needs someone. See [Alerts and tickets](#alerts-and-tickets) |
| **Administration**, **Accepted risks** | Record that a vulnerability is accepted until a date, with a reason and a name. See [Accepted risks](#accepted-risks) |
| Ask your own AI model | With `krino ui --model NAME`, each report has a box for asking the model about it. See [ai-model.md](ai-model.md) |

Scans run one at a time. A scan can be cancelled while it runs.

Everything on this page can also be done from a terminal, and what is set
up one way is there the other way. [The console and the command
line](console-and-command-line.md) lists each task both ways.

## Scans that repeat

Next to the Scan button, **How often** offers once, every day or every
week. A repeating scan is listed under **Scanned again by itself**, with
when it runs next and a button to stop it.

- The first check is compared with nothing. Each one after it is compared
  with the one before, and its row says "2 new since the last check" or
  "nothing new since the last check".
- "New" means a fix marked fix now, a credential, a sign of harm or an
  unsafe model file that the check before did not find. It is matched on
  the software and what is wrong with it, not on the image's digest, so a
  rebuilt image with the same flaw is not new.
- It runs for as long as whoever set it up could still start that scan
  themselves. When their account is turned off or their role changes, it
  stops, says why, and the stop is recorded.
- It runs only while `krino ui` is running. A console that was stopped for
  a week runs each repeating scan once when it starts again, not seven
  times.
- Setting one up needs the same permission as starting that scan. Stopping
  someone else's needs `cancel_scans`.
- From a terminal: `krino ui repeat add IMAGE --every week`, `list` and
  `remove`. One set up there is run by the console as the account the
  console runs under, and a console already running picks it up within a
  minute.

## Alerts and tickets

Under **Administration**, **Alerts and tickets**, someone who may manage
integrations (`connect`) adds the places Krino tells. From a terminal the
same list is `krino alert add`, `list`, `test` and `remove`, and
`krino assess IMAGE --alert` tells them after a scan made there.

| Place | What Krino does |
|---|---|
| A Slack channel | Posts a message to the channel's incoming webhook |
| A Microsoft Teams channel | Posts a card to the channel's workflow webhook |
| Jira | Opens an issue in the project you name, with a due date |
| ServiceNow | Creates a record in the table you name (`incident` unless you say otherwise) |
| Another system | Posts a short JSON document to an address you give |

**When.** A channel is told when a scan finds something to fix now, when a
repeating scan finds something new, or both: you choose. After its first
check a repeating scan speaks only when something is new. Saying the same
thing every morning is how alerts come to be ignored.

**Tickets.** Krino opens one ticket for each thing that needs someone now:
a fix marked fix now, a credential to replace, a sign of harm. At most ten
for one scan. It remembers which it has opened and does not open the same
one twice, however many times the same thing is found. It does not close
tickets or read them.

**What is sent.** What was scanned, how many things need someone now, the
first five by name, and a link to the report in the console. A ticket also
carries why, the vulnerability numbers, the due date and the steps. The
values of credentials are never sent, because Krino never keeps them. If
image names or file paths must not leave your network, do not add a place
outside it.

**Where it will not send.** Only to `https://` addresses. Never to the
machine Krino runs on, or to link-local addresses, which is where cloud
platforms serve a machine's own credentials. Redirects are not followed.
Addresses on your private network are allowed, because that is where Jira
and ServiceNow often are.

**Secrets.** A webhook address is itself a credential, so it is kept like
one: in a file under `secrets/` that only the account Krino runs as can
read. The page shows the host and nothing more. The same goes for a Jira
token or a ServiceNow password.

**Send a test** posts a message that says it is a test. For Jira and
ServiceNow the button is **Open a test ticket**, and it opens a real one
that says it is safe to close.

Every alert sent, ticket opened and failure is in the activity record.

## Accepted risks

Some vulnerabilities cannot be fixed this week: the vendor has no fix, or
the fix breaks something. Under **Administration**, **Accepted risks**,
someone with the `accept_risks` permission records the decision to live
with one for now. From a terminal the same list is `krino accept add`,
`list` and `remove`, and `krino assess` leaves out what is on it:

| Field | |
|---|---|
| Vulnerability | Its number. One at a time: there is no "accept everything" |
| Until | The date it ends. Needed, and at most a year away |
| Who answers for it | A person or a team |
| In which image | The image's name without a tag, so that a rebuild is still covered. Empty means everywhere |
| Why it is acceptable for now | At least a sentence. It is what an auditor reads |

What it does:

- From the next scan on, the vulnerability is left out of the plan and the
  counts, and listed in the report's **Accepted risks** tab with who
  decided, why and until when. The report's first line says how many are
  accepted. It never says "no known vulnerabilities found" when one was
  found and set aside.
- A vulnerability that is being used in real attacks is still marked so in
  that list, and the summary says how many accepted ones are.
- On the date it ends the vulnerability is counted again, and the report
  says the acceptance has run out. Nobody has to remember.
- Accepting, and ending an acceptance early, are in the activity record
  with the reason.
- Reports of scans made before the decision are as they were.

What it does not do:

- It does not fix anything, and it does not change what `krino admit`
  refuses or what `--fail-on` fails. Those look at what is in the image.
- It applies to vulnerabilities. A credential left in an image or a sign of
  harm cannot be accepted.
- It is not a VEX statement. If the software is not affected at all, say
  so with VEX (`krino plan --vex`), which is a claim about the software.
  An accepted risk is a decision about a real risk.

From the command line, `krino assess IMAGE --accepted FILE` reads the same
file the console keeps (`accepted.json`).

## What a fix does, and does not do

A fix is offered on the steps Krino can carry out: updating operating system
packages in an image to the vendor's fixed builds. Steps that need a person,
such as changing a library version in an application's source, have no
button and say why.

When you press **Fix this now**, Krino asks first and says what will happen.
Then it:

1. Builds a copy of the image on this machine, with only the affected
   packages updated.
2. Scans the copy. If anything it should have fixed is still there, or the
   update brought in something urgent, it stops and keeps nothing.
3. Names the fixed image in your own Podman storage and tells you how many
   vulnerabilities it closed.

It never publishes the image and never deploys it. Rolling a fixed image out
stays your decision.

Fixes need Ansible and Podman on the machine. Without them the page still
scans and explains, says what is missing, and keeps each playbook with its
scan so you can run it yourself.

From a terminal the same fix is `krino fix IMAGE --step N`, and
`krino fix IMAGE` lists the fixes there are. It runs the same playbook the
same way, and is recorded in the same place.

## Library updates

A vulnerable library is fixed where the application is built from, not in
the image. When the scan of one image finds libraries with a published
fix, its row has **Update libraries**.

1. An administrator connects the GitHub repository the application is
   built from, once, under **Administration**, **Integrations**: the
   repository, the dependency files in it that Krino may change, and a
   token. `krino integrate grant NAME` says what the token should and
   should not allow.
2. **Update libraries** reads those files and shows, line by line, what
   would change and which vulnerabilities each change closes. Nothing has
   been sent at this point.
3. **Open a pull request** proposes exactly that, on a branch of its own.

Krino changes version numbers only, in `requirements.txt`,
`pyproject.toml`, `package.json`, `pom.xml`, `build.gradle` and `go.mod`.
It does not move a library to a new major version unless
you tick the box, it never merges, and it never pushes to an existing
branch. Proposing needs the permission to run fixes; connecting the
repository needs the permission to connect things. Who proposed what, and
the address of the pull request, are in the activity record. The token is
never shown again and never recorded.

From a terminal: `krino fix-libraries --bundle FILE --repository NAME`,
with `--dry-run` to look first.

## Letting other people in

Give people accounts, or connect what your organisation already uses
(OpenID Connect, SAML or LDAP), and the console asks everyone to sign in and
lets each do exactly what they have been allowed. Three roles are built in,
an administrator can make more, and can give one person a little more than
their role. Roles are given to groups as well as to people, and a group can
follow a group in your directory, so nobody is set up one at a time.

After the first administrator is added from the command line, the rest is
done on the **Administration** tab: people, groups, roles, identity
providers, integrations and settings. The sign-in page offers only what has
been set up there. See [Signing in, and what each person may do](sign-in.md).

## Who it runs as

- **You.** Scans and fixes run as the user who started `krino ui`.
- **Never root, out of the box.** `krino ui` refuses to start as root. If a
  fix needs more privileges than you have, an administrator can run its
  playbook with `krino_become`, as described in [fix-options.md](fix-options.md).
  The page does not escalate.
- **This machine only.** It listens on `127.0.0.1` and refuses any other
  address. To use it from another machine, open an SSH tunnel.

## How the page is protected

- The address Krino prints carries a key. Opening it trades the key for a
  cookie in that browser, and the key is dropped from the address.
- Requests under any other host name are refused, so a page on another site
  cannot reach it through your browser.
- Anything that changes something must come from Krino's own page, as JSON.
- What you type can only ever be an image name or the name of something an
  administrator connected. It is never passed on as an option.
- A fix is found by its place in the plan. Nothing in a request names a
  file or a command.

## Where things are kept

Each scan is kept in `~/.local/state/krino/console/`, readable only by you:
the scan's data, the report as you saw it, and the playbooks for its fixes.
The same directory holds `accepted.json` (accepted risks),
`repeats.json` (the scans that repeat),
`alerts.json` (where alerts go and which tickets were opened),
`evidence-history.json` (when each vulnerability was first found, for the
auditor papers) and `secrets/`.
Scans are still listed the next time you start `krino ui`. Asking a model
about an earlier scan needs a fresh scan.

## Options

| Option | Use |
|---|---|
| `--addr 127.0.0.1:PORT` | Serve on a port you choose |
| `--model NAME` | Add a box for asking your own AI model |
| `--include-network-policies` | When scanning a cluster, also read which network policies select each workload |
| `--build-option OPTION` | An extra option for `podman build` when a fix runs, for unusual networks |
| `--dir DIR` | Keep scans somewhere else |

## How this relates to the evaluation console

The repository also has a larger console, started with `./quickstart.sh`.
It is built for reviewing evidence under separate approvals: its services
have no network access and no Podman, an administrator approves each image
and its advisory data before anything is scanned, and its remediation
screens propose changes without carrying them out.

`krino ui` is the direct route: scan what you can name, and fix it, as
yourself. The two are separate today. A scan made in `krino ui` leaves a
bundle beside it (`bundle.json`) that the evaluation console can import
under **Import saved reports**.

## What has been tested

Run as a non-root user, in a real browser:

- Scanned `registry.access.redhat.com/ubi9/ubi-minimal:9.4`: 421
  vulnerabilities, 2 to fix now.
- Pressed **Fix this now** on the first step. In about half a minute it
  built the updated image, scanned it and reported 287 of 287 closed. The
  fixed image was in that user's own Podman storage. Nothing was published.
- A name beginning with a dash was refused as not an image name.
- A scan that could not reach the registry said why.

- Set a scan to repeat, saw it listed with its next run, and stopped it.
- Added a Slack place and a Jira place from the page, at desktop and phone
  width. An address on the machine itself was refused. **Send a test** to
  an address that does not exist said "it could not be reached", without
  showing the address, and the failure was in the activity record.

- Accepted a real vulnerability (in musl, in an Alpine image) for 45 days
  from the page. A one-word reason was refused. The next scan's plan no
  longer held it, its row read "nothing to act on, and 1 vulnerability
  accepted for now", and the report listed it with the owner, the reason
  and the end date.

Not tested: sending to the real Slack, Teams, Jira or ServiceNow. The
messages and tickets are tested against a stand-in server that checks their
form, which was written from each service's documentation.

Not tested: scanning a cluster or registry from the page (the same scan is
tested from the command line), a fix that fails its proof on a real image,
and asking a live AI model.

The Download menu was used in a real browser against a real scan: the
auditor papers, the CSV and the Excel file were each saved, and the papers
and the CSV opened and read, on a
desktop and a phone-sized screen, with no errors on the page.
