# Signing in, and what each person may do

Started plainly, `krino ui` is for one person on one machine. This page is
about the other way to run it: shared, where each person signs in and can do
exactly what they have been allowed.

```sh
krino ui user add ada --role admin
krino ui --addr 0.0.0.0:8443 --public-url https://krino.example.com \
         --tls-cert krino.crt --tls-key krino.key
```

The first command prints a password for Ada's first sign-in. From then on
the console asks everybody to sign in.

Everything after that first administrator can be done in the browser, on
the **Administration** tab:

| Under Administration | What is done there | Needs |
|---|---|---|
| People | Krino accounts: add, set a role, reset a password, stop, remove | `manage_people` |
| Groups | Give roles and permissions to many people at once | `manage_people` |
| Roles | Make your own sets of permissions | `manage_roles` |
| Identity providers | Let people sign in with what the organisation already uses | `manage_settings` |
| Integrations | Connect clusters and registries to scan | `connect` |
| Settings | Sign-in settings, and what this console is running as | `manage_settings` |

Someone sees only the parts they hold the permission for, and does not see
the tab at all if they hold none.

## Permissions

Everything the console can do needs one of twelve permissions. A person
holds permissions through their role, and an administrator can give one
person more.

| Permission | What it allows | Administrator | User | Auditor |
|---|---|:-:|:-:|:-:|
| `read_reports` | Open reports | yes | yes | yes |
| `download_reports` | Download reports and the list of scans | yes | yes | yes |
| `scan` | Scan an image by name, once or on a repeat; cancel your own scans | yes | yes | |
| `scan_connected` | Scan a whole connected cluster or registry, once or on a repeat | yes | yes | |
| `cancel_scans` | Cancel other people's scans, and stop their repeating scans | yes | | |
| `ask_model` | Ask the connected AI model about a report | yes | yes | |
| `fix` | Carry out fixes | yes | | |
| `accept_risks` | Record that a vulnerability is accepted until a date, and end that early | yes | | |
| `connect` | Add, check and remove clusters and registries, and the places alerts and tickets go | yes | | |
| `manage_people` | Add people, set roles, reset passwords; make and change groups | yes | | |
| `manage_roles` | Make, change and remove roles | yes | | |
| `manage_settings` | Set up identity providers; change sign-in settings | yes | | |
| `read_activity` | Read the record of who did what | yes | | yes |

`krino ui permissions` prints this list. Six of them, `fix`, `accept_risks`, `connect`,
`manage_people`, `manage_roles` and `manage_settings`, are marked "changes things" wherever
they can be given out, so that giving one is a deliberate act.

Permissions are checked by the server on every request. The pages hide what
someone cannot do, but that is a courtesy: asking for it directly is
refused, and the refusal is recorded.

## Roles

Three roles come with Krino and cannot be changed: **Administrator**,
**User** and **Auditor**, as in the table above.

An administrator makes more, each a chosen set of permissions, under
**Administration**, **Roles**, or from the command line:

```sh
krino ui role add remediator --label Remediator \
      --allow read_reports,scan,fix
krino ui user role sam remediator
krino ui role change remediator --allow read_reports,scan
krino ui role list
krino ui role remove remediator
```

- Changing a role changes what everyone who has it may do, on their very
  next request. Nobody has to sign in again.
- A role somebody still has, or a group still gives, cannot be removed.
- A role you made can be given to a group, exactly like a built-in one.

## One person, a little more

To let one person do something their role does not, without making a role
for them, give them the permission directly. On the People page it is the
button in the **Also allowed** column; from the command line:

```sh
krino ui user allow eve fix
krino ui user disallow eve fix
```

## Groups

A group gives its roles and permissions to everyone in it, so nobody has to
be set up one at a time. Make one under **Administration**, **Groups**. A
group has:

- **what it gives**: one or more roles, and any single permissions besides;
- **Krino accounts in it**, ticked by hand;
- **groups it follows** at an identity provider. Whoever is in that group
  there is in this group here.

Someone in several groups holds everything any of them gives, on top of
their own role. A change to a group, or to who is in it, applies on each
person's very next request.

People who sign in through an identity provider need no account in Krino at
all. They are let in because a group they are in gives them a role, and
they are not let in when none does.

```sh
krino ui group add platform --label "Platform team" --role admin \
      --follow corp-ldap="cn=platform,ou=groups,dc=example,dc=com"
krino ui group add scanners --role user --allow read_activity --member sam,tom
krino ui group list
krino ui group remove scanners
```

### Keeping groups in step with a directory

For an LDAP directory or Active Directory, Krino asks the directory itself:

- **Import from a directory** lists the directory's groups, with how many
  people are in each. Tick the ones you want; each becomes a group here
  that follows it. An imported group gives nothing until you choose what it
  gives.
- Krino asks the directory again every 15 minutes (a setting), and whenever
  someone presses **Check now**. For everyone signed in through that
  directory it reads their groups afresh. Someone moved between groups
  holds what their new groups give from their next request. Someone the
  directory no longer has is signed out.
- If the directory cannot be reached, nothing is taken from anybody. People
  keep what they had until it answers again, and the page says it could not
  be asked.
- Groups are looked for across the directory's whole domain. To look in
  one place only, give the group base when adding the directory (under
  More settings), or `--group-base`.

For OpenID Connect and SAML, the provider tells Krino a person's groups
when they sign in, and only then. So:

- a group here follows a provider group by its name, as the provider sends
  it. Krino offers the names it has already seen at sign-in, and any other
  can be typed;
- a change of group at the provider takes effect the next time the person
  signs in. A session lasts ten hours at most by default (a setting), so
  that is the longest a removed person keeps their access. To end it sooner,
  remove the group's link or the provider; both apply at once.

## Nobody hands out more than they hold

Someone can be trusted to manage people without being trusted with
everything. So that this cannot be used to climb:

- nobody gives a person, a role or a group a permission they do not hold
  themselves;
- nobody changes, stops, removes, or resets the password of a person who
  holds a permission they do not;
- nobody changes or removes a group that gives something they do not hold,
  or puts themselves in one;
- nobody sets up an identity provider rule that gives something they do not
  hold, and nobody changes or removes a provider through which somebody
  gets more than they hold. Whoever decides where a provider's answers come
  from decides who is in its groups;
- nobody changes what they themselves may do.

The command line is not held to this. Whoever can run it already owns the
account the console runs as.

There is always an administrator: Krino refuses a change that would leave
nobody able to manage it.

## People with a Krino account

```sh
krino ui user add NAME --role ROLE
krino ui user list
krino ui user password NAME      # a new one-time password
krino ui user disable NAME       # or enable, or remove
```

- **Passwords.** A new person gets a password Krino makes up, shown once to
  whoever added them. They must replace it the first time they sign in, and
  can do nothing else until they have. A password needs at least 12
  characters; there are no other rules, because length is what makes one
  hard to guess. An administrator can ask for longer under Settings, never
  shorter.
- **How they are kept.** Never as typed. Each is stored as a salted hash
  stretched with PBKDF2-HMAC-SHA-256, 600,000 rounds, in a file only the
  account running Krino can read.
- **Guessing.** After five wrong passwords for a name (a setting), that name is locked
  for a minute, and for longer each time after, up to fifteen minutes. One
  address making many wrong tries is slowed the same way. This covers
  directory passwords too.

## Identity providers

Krino can ask what your organisation already uses who someone is. Three
kinds are supported, and several can be set up at once.

| Kind | How people sign in | Reaches |
|---|---|---|
| OpenID Connect | At the provider. Krino never sees the password. | Microsoft Entra ID, Google, Amazon Cognito, Okta, Ping, Keycloak, Dex |
| SAML 2.0 | At the provider. Krino never sees the password. | AWS IAM Identity Center, Google Workspace, Entra ID, Okta, ADFS, Keycloak |
| LDAP | On Krino's sign-in page. The directory checks the password; Krino does not keep it. | Active Directory, FreeIPA, Red Hat Directory Server, OpenLDAP |

**The sign-in page offers what has been set up, and nothing else.** With no
provider there is a name and a password. Add Okta and there is one more
button, called what you called it. No list of providers Krino could use is
ever shown to somebody signing in.

### From the Administration page

Under **Administration**, **Identity providers**, press **Add an identity
provider**, choose what your people sign in with, and fill in the few
fields that type needs. Then:

- it is in use, and on the sign-in page, as soon as it is saved. Nothing is
  restarted;
- the page shows what to register at the provider (the address to send
  people back to, or Krino's SAML metadata);
- **Check** tries the settings now and says in words what it found;
- a secret typed in is kept in a file only Krino's account can read, and is
  never shown again. A certificate authority is pasted in, and SAML
  metadata is pasted in or given by its https address. Nothing on the page
  names a file on the Krino machine.

Give roles there by group, person or email domain, or leave that empty and
have a group under **Groups** follow one of the provider's groups.

Setting up a provider from a web page means that somebody who gets hold of
a session that holds `manage_settings` could point sign-in somewhere else.
Three things stand in the way: the change is refused unless that person
holds everything anybody gets through the provider, it is written to the
record before it is made, and a console started with `--lock-providers`
takes providers from the command line only.

### From the command line

Each is added with `krino ui provider add NAME --type TYPE`. The type fills
in what is usual for that provider:

```sh
# Microsoft Entra ID (Azure)
krino ui provider add entra --type entra --tenant TENANT-ID \
      --client-id ID --client-secret file:/etc/krino/entra.secret \
      --group GROUP-OBJECT-ID=admin

# Google and Google Workspace (GCP). Google sends no groups: use a domain or a person.
krino ui provider add google --type google \
      --client-id ID --client-secret file:/etc/krino/google.secret \
      --domain example.com=user --person ada@example.com=admin

# AWS IAM Identity Center, by SAML. The metadata is the file or address
# Identity Center shows for the application you add there.
krino ui provider add aws --type aws --metadata identity-center-metadata.xml \
      --group platform-team=admin --group developers=user

# Amazon Cognito
krino ui provider add cognito --type cognito --region eu-west-1 --user-pool POOL-ID \
      --client-id ID --group admins=admin

# Okta, Keycloak, or any OpenID Connect provider
krino ui provider add okta --type okta --okta-domain example.okta.com --client-id ID --group Everyone=user
krino ui provider add sso --type keycloak --issuer https://sso.example.com/realms/corp --client-id krino \
      --client-secret file:/etc/krino/oidc.secret --group security-audit=auditor

# Any SAML 2.0 provider
krino ui provider add corp --type saml --metadata https://idp.example.com/metadata --group audit=auditor

# Active Directory, or any LDAP directory
krino ui provider add ad --type active-directory --url ldaps://dc.example.com \
      --bind-dn "CN=krino,OU=Service Accounts,DC=example,DC=com" --bind-password file:/etc/krino/ad.secret \
      --user-base "DC=example,DC=com" --group "Krino Admins"=admin
krino ui provider add ipa --type ldap --url ldaps://ipa.example.com \
      --bind-dn uid=krino,cn=sysaccounts,cn=etc,dc=example,dc=com --bind-password file:/etc/krino/ipa.secret \
      --user-base cn=users,cn=accounts,dc=example,dc=com --group admins=admin
```

Then:

```sh
krino ui provider show NAME --public-url https://krino.example.com   # what to register at the provider
krino ui provider check NAME                                         # try the settings now
krino ui provider list
```

A console that is already running reads a provider added from the command
line the next time it starts.

### Who gets which role

Whatever the kind, a provider only says who someone is. What they may do is
decided here, by any of:

- `--group GROUP=ROLE`: a group at the provider;
- `--person EMAIL=ROLE`: one person;
- `--domain example.com=ROLE`: everyone with an address at a domain;
- `--everyone ROLE`: everyone the provider vouches for.

Or by none of these: a provider can be added with no rule at all, and a
[group](#groups) that follows one of its groups gives the roles.

Someone matched more than once holds every role they matched. Someone
matched by nothing, and in no group that gives a role, is not let in, and
is told to ask an administrator.

### OpenID Connect

Register Krino at the provider as a web application using the authorization
code flow, with the redirect address `provider show` prints. Krino reads
groups from the `groups` claim of the ID token; set `--groups-claim` if
yours is named differently (a dot reaches a nested claim, such as
`realm_access.roles`).

Krino believes the provider's signed statement only when it is signed by a
key the provider publishes, was issued by that provider for this client,
has not expired, and answers the sign-in this browser began. A statement
that is unsigned, or signed with a shared secret, is never accepted.

### SAML 2.0

Give Krino the provider's metadata, as an address or a file. It is read
once, when you add the provider, and the provider's signing certificate is
recorded from it. At the provider, add Krino as an application with the
reply address and entity ID that `provider show` prints; a provider that
imports metadata can read Krino's from the entity ID address.

Set the provider to **sign the assertion with SHA-256**, to **not encrypt
it**, and to send groups as an attribute (`groups`, or name yours with
`--groups-attribute`).

Krino believes a statement only when:

- it, or the response carrying it, is signed with a certificate recorded
  when the provider was added, and that certificate is within its dates. A
  certificate inside the message is ignored;
- what is read is exactly what was signed: the name, groups and conditions
  are read from the signed text and nothing else in the message;
- it was issued by this provider, for this console, for the sign-in this
  browser began, and is within its time limits.

**Who checks the signature.** The signature is checked by
[goxmldsig](https://github.com/russellhaering/goxmldsig), the XML signature
library that other SAML implementations in Go are built on, and not by code
of Krino's own. Krino's part is what goes on around it:

- before the library sees a message, Krino decides which one signature is
  allowed to count and refuses every shape of message that leaves that in
  doubt: a second signature anywhere in the signed part, a signature that
  names nothing in particular or names another part, the same ID on two
  parts, a signature outside the usual place;
- Krino accepts fewer ways of signing than the library does. SHA-1, for the
  signature or for the digest, is refused, and so is any way of writing the
  message out for signing other than the one SAML providers use (exclusive
  canonical XML, without comments);
- after the library has checked it, Krino reads only what the library says
  was signed.

An encrypted statement, one with a document type declaration, and one that
arrives without having been asked for are refused as well.

**Certificates.** When the provider replaces its certificate, set the
provider up again with its new metadata; while both are in the metadata,
both are recorded and either is accepted. A recorded certificate that has
passed its end date is no longer believed, and people signing in are told
that this is why: renew it at the provider and set the provider up again
before that date. `krino ui provider check NAME` shows the date.

### LDAP and Active Directory

People type their directory name and password on Krino's sign-in page.
Krino finds their entry, then asks the directory to accept that entry with
the password they typed. The directory decides.

- The connection is encrypted: `ldaps://`, or `ldap://` with `--start-tls`.
  Krino refuses to send a password to a directory in the clear. Use
  `--ca-file` for a private certificate authority.
- Krino looks people up as a service account you give it (`--bind-dn`,
  `--bind-password`), which needs only to read people and groups.
- Groups are read from each person's `memberOf`, and matched by the group's
  short name or its full name, whatever the capitals. Where a directory
  does not list groups on the person, give `--group-base`.
- An account the directory still has but has turned off (disabled in
  Active Directory, or locked by an administrator in a 389 or FreeIPA
  directory) cannot sign in, and at the next check of the directory anyone
  signed in with it is signed out.

With the **Microsoft Active Directory** type, three things are set for you:

- people sign in as `name`, `name@example.com` or `DOMAIN\name`, whichever
  they are used to;
- groups inside groups count: someone in a group that is itself in
  `Krino Admins` is in `Krino Admins`. (The directory is asked to follow
  the chain; set **How a person's groups are found** yourself to change
  that.);
- the account Krino looks people up with can be given as
  `krino@example.com` instead of its full name in the directory.

A directory with a great many groups lists the first 1,000 for choosing
from, with a box to filter them by name, and says when there are more. A
group that is not listed can still be followed by typing its name.
- A name Krino has an account for is only ever checked against that
  account. Its password is never offered to the directory.
- An empty password is never accepted, though a directory would say yes.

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
so a change of group at an OpenID Connect or SAML provider takes effect
within a working day. Both times, the shortest password, the number of
wrong passwords before a lockout, and how often directory groups are
checked are under **Administration**, **Settings**, within limits Krino
keeps: a session never outlasts 72 hours, and a password is never shorter
than 12 characters. A change applies at once, to people already signed in.
Sessions are kept in memory: restarting the console signs everyone out.

## Who a scan or a fix runs as

On the machine Krino runs on, as the account that started `krino ui`,
whoever pressed the button. That account needs no root. A fix builds the
fixed image in that account's Podman storage; nothing is published or
deployed.

## Integrations from the page

Someone with `connect` adds a cluster or registry under **Administration**,
**Integrations**, checks that its credential works, and removes it.

The page offers less than `krino integrate add` on purpose. A credential is
typed in and kept by Krino in a file only its account can read; it cannot be
named by path. Settings that name a file on the Krino machine, such as a
kubeconfig, or that run a helper program, can only be set on that machine.
That way a web session cannot be used to read the machine's files.

The permissions Krino needs on a cluster are still granted by that
platform's administrator. `krino integrate grant NAME` prints what to
apply. Krino never applies it.

## The record of who did what

Every sign-in (and which provider it came through), sign-out, scan,
cancelled scan, fix, report opened or downloaded, and every change to
people, groups, roles, identity providers, settings and integrations is
recorded, as is what each check of the directory groups changed and who it
signed out, with who did it, what they were
at the time, when, and from which address. So is everything that was
refused, including wrong passwords and attempts to hand out a permission
not held. Passwords and credentials are never written to it.

Anyone with `read_activity` reads it on the **Activity** page and can
download it. It is kept in `activity.log` in the console's directory, one
entry per line, only ever added to. A fix, or a change to an integration
or an identity provider, is not carried out if the record cannot be
written.

## What has been tested

Run as a non-root user, in a real browser, against a real Keycloak 26 and a
real 389 Directory Server:

- **LDAP:** two people signed in with their directory passwords and got the
  roles their groups map to, one matched by short name and one by full
  name. A person in no mapped group, a wrong password, and the name `*`
  were refused. `ldaps://` and StartTLS both worked with the directory's
  certificate authority, and were refused without it.
- **OpenID Connect:** signed in through Keycloak and got the mapped role.
- **SAML:** signed in through Keycloak two ways, with the assertion signed
  and with the whole response signed. Groups arrived as names in one and as
  paths in the other; a role given by email domain applied as well. Someone
  in no mapped group was not let in. Two of these real signed statements
  are kept as tests.
- **Roles and permissions:** a role made on the page; a "Remediator" role
  given to a provider group, whose member ran a real fix (287 of 287
  vulnerabilities closed) but was refused a download and a registry scan;
  an auditor given `fix` and nothing else; a help-desk role that could not
  make an administrator, reset an administrator's password, or make a role
  that can fix.

- **Active Directory:** against a Samba Active Directory domain controller
  (Samba 4.25), added on the Administration page with the Microsoft Active
  Directory type. Unencrypted `ldap://` was refused; `ldaps://` was refused
  until the domain's certificate authority was pasted in, and then worked,
  as did `ldap://` with StartTLS. The 44 groups of the domain were listed
  and three imported. People signed in as `bwayne`, `BWayne`,
  `bwayne@domain1.sink.test` and `DOMAIN1\bwayne`. Someone in an
  administrators' group only through another group was an administrator. A
  disabled account, a wrong password, and people in no followed group were
  refused. Then, with four people signed in, the directory was changed:
  one taken out of a group, one disabled, one deleted, one taken out of the
  inner group. After **Check now** the first three were signed out and the
  fourth was no longer an administrator.
- **SAML through the signature library:** signed in through Keycloak three
  ways: the statement signed (SHA-256), the whole response signed, and
  both signed (SHA-512).
- **Set-up from the page, groups and group sync:** starting with one
  administrator and nothing else, a Keycloak realm and the directory were
  both added on the Administration page and checked from it. The sign-in
  page offered nothing but a name and password before, the one Keycloak
  button after, and no button again once Keycloak was removed. Until a
  group gave them a role, nobody from either was let in. Two directory
  groups were imported and given roles, and a third group followed a
  Keycloak group by name: their members then signed in as Administrator,
  Auditor and User, and people in no followed group were refused. Then the
  directory was changed underneath: one person deleted, one moved out of a
  group, one moved in. After **Check now** the deleted person was signed
  out, the moved one lost the role, and the new member could sign in.
  Removing the Keycloak provider signed out the person who had come
  through it on their next request.

In unit tests, forged SAML statements of the known kinds are refused: an
unsigned statement slipped in beside a signed one, a signed one hidden
inside an unsigned one, a changed name or group, another issuer, audience,
recipient or sign-in, an expired one, a comment placed inside a name, a
second signature planted inside the signed part, a signature that names
nothing or names another part, SHA-1, and a key or certificate of the
sender's own placed inside the message. The statements the tests sign are
written out by a second, separate implementation kept for that purpose, so
the library and that implementation have to agree for a test to pass. Each
of Krino's rules has been switched off in turn to confirm that a test
fails without it.

## What it does not do yet, and what to know

- **Sign-in has not had an independent security review.** SAML signatures
  are checked by an established library, kept at a version with every
  published advisory fixed; that library has had signature-bypass
  advisories of its own in the past, which is why Krino's rules around it
  stay. Krino's LDAP client and its reading of OpenID Connect tokens are
  still its own code, narrow on purpose and tested against real servers.
  Have the whole sign-in path reviewed before relying on it where it
  matters.
- **Not tested against the cloud providers themselves.** Entra ID, Google,
  AWS IAM Identity Center, Cognito and Okta are reached with the same two
  protocols tested against Keycloak, and the presets only fill in their
  addresses, but none has been signed in to from here. Active Directory
  was tested against Samba's implementation of it, not against a Windows
  domain controller. A very large group, which Windows hands back a part
  at a time, is handled in code and a unit test but has not been seen for
  real, and a forest of several domains has not been tried.
- **SAML:** sign-in must start at Krino; a provider's own "launch" tile
  that posts unasked is refused. Encrypted assertions are not read. Signing
  out of Krino does not sign you out of the provider.
- **Group sync is by asking, not by being told.** Krino asks an LDAP
  directory on a schedule. It has no SCIM endpoint, so an OpenID Connect or
  SAML provider cannot push a change to it: there, a change of group is
  seen at the person's next sign-in. Groups inside groups are followed in
  Active Directory only with the filter given above.
- **No Kerberos or Windows single sign-on.**
- **Teams.** Everyone who can open reports can open every report. There is
  no way yet to limit a person or a group to some scans or some
  integrations.
- **A tamper-evident record.** The activity file is private and
  append-only, but nothing yet proves it has not been edited by whoever
  runs the machine.
- **More than one copy of the console** sharing sessions.
