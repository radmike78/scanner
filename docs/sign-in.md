# Signing in, and what each person may do

Started plainly, `krino ui` is for one person on one machine. This page is
about the other way to run it: shared, where each person signs in and can do
what their role allows.

```sh
krino ui user add ada --role admin
krino ui --addr 0.0.0.0:8443 --public-url https://krino.example.com \
         --tls-cert krino.crt --tls-key krino.key
```

The first command prints a password for Ada's first sign-in. From then on
the console asks everybody to sign in.

## The three roles

| | Administrator | User | Auditor |
|---|:-:|:-:|:-:|
| Read and download reports | yes | yes | yes |
| Start scans, and cancel their own | yes | yes | no |
| Scan a connected cluster or registry | yes | yes | no |
| Carry out a fix | yes | no | no |
| Connect, check and remove clusters and registries | yes | no | no |
| Add people, change roles, reset passwords | yes | no | no |
| Read the record of who did what | yes | no | yes |
| Cancel a scan someone else started | yes | no | no |

Nothing a user or an auditor can do changes anything outside Krino. A user
scans and reads. An auditor reads, including the record of who did what, and
starts nothing.

The roles are checked by the server on every request. The pages hide what a
role cannot do, but that is a courtesy: asking for it directly is refused,
and the refusal is recorded.

## People with a Krino account

Whoever runs the console adds the first administrator from the command
line. After that an administrator adds people on the **People** page.

```sh
krino ui user add NAME --role admin|user|auditor
krino ui user list
krino ui user role NAME auditor
krino ui user password NAME      # a new one-time password
krino ui user disable NAME       # or enable, or remove
```

- **Passwords.** A new person gets a password Krino makes up, shown once to
  whoever added them. They must replace it the first time they sign in, and
  can do nothing else until they have. A password needs at least 12
  characters; there are no other rules, because length is what makes one
  hard to guess.
- **How they are kept.** Never as typed. Each is stored as a salted hash
  stretched with PBKDF2-HMAC-SHA-256, 600,000 rounds, in a file only the
  account running Krino can read.
- **Guessing.** After five wrong passwords for a name, that name is locked
  for a minute, and for longer each time after, up to fifteen minutes. One
  address making many wrong tries is slowed the same way.
- **Changes apply at once.** Removing someone, stopping them or changing
  their role takes effect on the next thing they do, whether it was done on
  the People page or from the command line.
- **There is always an administrator.** Krino refuses a change that would
  leave nobody able to manage it, and an administrator cannot demote or
  remove themselves.

## People from your identity provider

Krino signs people in through an identity provider with OpenID Connect,
which Keycloak and Red Hat build of Keycloak, Microsoft Entra ID, Okta, Ping
and Google all speak. Their password is typed at the provider and never
reaches Krino. Groups at the provider decide the role here.

```sh
krino ui provider set \
  --issuer https://sso.example.com/realms/corp \
  --client-id krino \
  --client-secret file:/etc/krino/oidc.secret \
  --label "Example Corp" \
  --group platform-team=admin \
  --group developers=user \
  --group security-audit=auditor

krino ui provider check
```

At the provider, register Krino as a confidential client using the
authorization code flow, and give it this address to send people back to:
the console's `--public-url` followed by `/auth/provider/return`.

- **Groups.** Krino reads them from the `groups` claim of the ID token. Set
  `--groups-claim` if yours is named differently; a dot reaches a nested
  claim, such as `realm_access.roles`. Someone in two mapped groups gets the
  role of the more trusted one. Someone in none is not let in, and is told
  to ask an administrator.
- **No groups.** For a provider that does not send groups, name people by
  email: `--person ada@example.com=admin`. The address counts only when the
  provider says it has verified it.
- **The secret** is named by reference, `env:NAME` or `file:/path`, never
  written into Krino's own file.
- **Who sets this up.** Whoever runs Krino, from the command line. It
  cannot be changed from a web page, so somebody who gets hold of an
  administrator's session cannot point sign-in somewhere else.
- **Both at once.** Krino accounts and the provider can be used together.
  Keeping one Krino administrator account means you can still get in if the
  provider is down.

What Krino checks before believing the provider: the statement of who
signed in is signed by a key the provider publishes, was issued by that
provider for this client, has not expired, and answers the sign-in this
browser began. A statement that is unsigned, or signed with a shared secret,
is never accepted.

## Serving it to other people

The console refuses to listen on anything but this machine until all of
these are true:

- at least one person has an account or a provider is set, so everyone
  signs in;
- `--public-url` says the https address people open, and only requests made
  under that name are answered;
- the connection is HTTPS: either `--tls-cert` and `--tls-key`, or
  `--behind-proxy` when a proxy in front ends HTTPS.

It still does not run as root, and a port below 1024 needs a proxy or a
port forward in front, not more privileges for Krino.

A session ends after an hour without use, and after ten hours regardless,
so a change of group at the provider takes effect within a working day.
Sessions are kept in memory: restarting the console signs everyone out.

## Who a scan or a fix runs as

On the machine Krino runs on, as the account that started `krino ui`,
whoever pressed the button. That account needs no root. A fix an
administrator runs builds the fixed image in that account's Podman storage;
nothing is published or deployed.

## Connections from the page

An administrator adds a cluster or registry on the **Connections** page,
checks that its credential works, and removes it.

The page offers less than `krino integrate add` on purpose. A credential is
typed in and kept by Krino in a file only its account can read; it cannot be
named by path. Settings that name a file on the Krino machine, such as a
kubeconfig, or that run a helper program, can only be set on that machine.
That way a web session cannot be used to read the machine's files.

The permissions Krino needs on a cluster are still granted by that
platform's administrator. `krino integrate grant NAME` prints what to
apply. Krino never applies it.

## The record of who did what

Every sign-in, sign-out, scan, cancelled scan, fix, report opened or
downloaded, change to people and change to connections is recorded with who
did it, their role, when, and from which address. So is everything that was
refused, including wrong passwords. Passwords and credentials are never
written to it.

Administrators and auditors read it on the **Activity** page and can
download it as a file. It is kept in `activity.log` in the console's
directory, one entry per line, only ever added to. A fix, or a change to a
connection, is not carried out if the record cannot be written.

## Reports for an auditor

From any report: the report itself as a page, the findings as a spreadsheet
or CSV, the findings as SARIF, and everything the scan recorded. From the
list of scans: the list as a file, with who asked for each and what was
found.

## What has been tested

Run as a non-root user, in a real browser, with a real Keycloak 26:

- One person in each role, with Krino accounts: each was made to choose
  their own password first, then saw only what their role allows. The user
  and the auditor were refused when they asked directly for a fix, the
  people list and a new connection.
- One person in each of three Keycloak groups signed in at Keycloak and got
  the mapped role. A fourth, in no mapped group, was not let in.
- An administrator who signed in through Keycloak ran a real fix: 287 of 287
  vulnerabilities closed, in about half a minute.
- An administrator connected a registry from the page and checked it.
- An auditor downloaded all five report files and read the activity record,
  which showed the refusals.
- After a restart, saved reports opened with a fix button for the
  administrator and without one for the auditor.

## What it does not do yet

- **SAML and LDAP** directly. Use an OpenID Connect provider in front of
  them; Keycloak and Dex both do this.
- **Teams.** Everyone who can read reports can read every report. There is
  no way yet to limit a person to some scans.
- **More roles, or custom ones.** There are three.
- **A tamper-evident record.** The activity file is private and
  append-only, but nothing yet proves it has not been edited by whoever
  runs the machine.
- **More than one copy of the console** sharing sessions.

Not tested: Microsoft Entra ID, Okta and Google themselves (the same
protocol, tested against Keycloak and in unit tests), serving over HTTPS
with a real certificate on a real network, and many people at once.
