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
| **Open report** | The full explained report: summary, what to do first, vulnerabilities grouped by kind of flaw, AI workloads |
| **Fix this now**, on a step of the plan | After you confirm, Krino builds an updated copy of the image, scans the copy to prove the fix, and tells you what it closed |
| Ask your own AI model | With `krino ui --model NAME`, each report has a box for asking the model about it. See [ai-model.md](ai-model.md) |

Scans run one at a time. A scan can be cancelled while it runs.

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

Not tested: scanning a cluster or registry from the page (the same scan is
tested from the command line), a fix that fails its proof on a real image,
and asking a live AI model.
