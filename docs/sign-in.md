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

## Permissions

Everything the console can do needs one of eleven permissions. A person
holds permissions through their role, and an administrator can give one
person more.

| Permission | What it allows | Administrator | User | Auditor |
|---|---|:-:|:-:|:-:|
| `read_reports` | Open reports | yes | yes | yes |
| `download_reports` | Download reports and the list of scans | yes | yes | yes |
| `scan` | Scan an image by name; cancel your own scans | yes | yes | |
| `scan_connected` | Scan a whole connected cluster or registry | yes | yes | |
| `cancel_scans` | Cancel other people's scans | yes | | |
| `ask_model` | Ask the connected AI model about a report | yes | yes | |
| `fix` | Carry out fixes | yes | | |
| `connect` | Add, check and remove clusters and registries | yes | | |
| `manage_people` | Add people, set roles, reset passwords | yes | | |
| `manage_roles` | Make, change and remove roles | yes | | |
| `read_activity` | Read the record of who did what | yes | | yes |

`krino ui permissions` prints this list. Four of them, `fix`, `connect`,
`manage_people` and `manage_roles`, are marked "changes things" wherever
they can be given out, so that giving one is a deliberate act.

Permissions are checked by the server on every request. The pages hide what
someone cannot do, but that is a courtesy: asking for it directly is
refused, and the refusal is recorded.

## Roles

Three roles come with Krino and cannot be changed: **Administrator**,
**User** and **Auditor**, as in the table above.

An administrator makes more, each a chosen set of permissions, on the
**People** page or from the command line:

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
- A role somebody still has cannot be removed.
- A role you made can be given to a group at an identity provider, exactly
  like a built-in one.

## One person, a little more

To let one person do something their role does not, without making a role
for them, give them the permission directly. On the People page it is the
button in the **Also allowed** column; from the command line:

```sh
krino ui user allow eve fix
krino ui user disallow eve fix
```

## Nobody hands out more than they hold

Someone can be trusted to manage people without being trusted with
everything. So that this cannot be used to climb:

- nobody gives a person or a role a permission they do not hold themselves;
- nobody changes, stops, removes, or resets the password of a person who
  holds a permission they do not;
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
  hard to guess.
- **How they are kept.** Never as typed. Each is stored as a salted hash
  stretched with PBKDF2-HMAC-SHA-256, 600,000 rounds, in a file only the
  account running Krino can read.
- **Guessing.** After five wrong passwords for a name, that name is locked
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

Restart the console after adding or changing a provider.

### Who gets which role

Whatever the kind, a provider only says who someone is. What they may do is
decided here, by any of:

- `--group GROUP=ROLE`: a group at the provider;
- `--person EMAIL=ROLE`: one person;
- `--domain example.com=ROLE`: everyone with an address at a domain;
- `--everyone ROLE`: everyone the provider vouches for.

Someone matched more than once holds every role they matched. Someone
matched by nothing is not let in, and is told to ask an administrator.

Providers are set up from the command line only, by whoever runs Krino. They
cannot be changed from a web page, so somebody who gets hold of an
administrator's session cannot point sign-in somewhere else.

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
  when the provider was added. A certificate inside the message is ignored;
- what is read is exactly what was signed: the name, groups and conditions
  are read from the signed text and nothing else in the message;
- it was issued by this provider, for this console, for the sign-in this
  browser began, and is within its time limits.

A statement signed with SHA-1, an encrypted one, one with a document type
declaration, and one that arrives without having been asked for are all
refused. When the provider replaces its certificate, add the provider again.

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
- For groups inside groups in Active Directory, add
  `--group-filter "(member:1.2.840.113556.1.4.1941:=%s)"`.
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
so a change of group at a provider takes effect within a working day.
Sessions are kept in memory: restarting the console signs everyone out.

## Who a scan or a fix runs as

On the machine Krino runs on, as the account that started `krino ui`,
whoever pressed the button. That account needs no root. A fix builds the
fixed image in that account's Podman storage; nothing is published or
deployed.

## Connections from the page

Someone with `connect` adds a cluster or registry on the **Connections**
page, checks that its credential works, and removes it.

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
people, roles and connections is recorded with who did it, what they were
at the time, when, and from which address. So is everything that was
refused, including wrong passwords and attempts to hand out a permission
not held. Passwords and credentials are never written to it.

Anyone with `read_activity` reads it on the **Activity** page and can
download it. It is kept in `activity.log` in the console's directory, one
entry per line, only ever added to. A fix, or a change to a connection, is
not carried out if the record cannot be written.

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

In unit tests, forged SAML statements of the known kinds are refused: an
unsigned statement slipped in beside a signed one, a signed one hidden
inside an unsigned one, a changed name or group, another issuer, audience,
recipient or sign-in, an expired one, and a comment placed inside a name.

## What it does not do yet, and what to know

- **Krino's SAML signature check and LDAP client are its own code,** written
  without a third-party library, to keep what Krino depends on small. They
  are narrow on purpose and tested against real servers, but they have not
  had an independent security review. Have one done before relying on them
  where it matters.
- **Not tested against the cloud providers themselves.** Entra ID, Google,
  AWS IAM Identity Center, Cognito and Okta are reached with the same two
  protocols tested against Keycloak, and the presets only fill in their
  addresses, but none has been signed in to from here. Active Directory is
  reached like the LDAP server tested, with its own filter.
- **SAML:** sign-in must start at Krino; a provider's own "launch" tile
  that posts unasked is refused. Encrypted assertions are not read. Signing
  out of Krino does not sign you out of the provider.
- **No Kerberos or Windows single sign-on,** and no automatic creation or
  removal of accounts from a provider (SCIM).
- **Teams.** Everyone who can open reports can open every report. There is
  no way yet to limit a person to some scans or some connections.
- **A tamper-evident record.** The activity file is private and
  append-only, but nothing yet proves it has not been edited by whoever
  runs the machine.
- **More than one copy of the console** sharing sessions.
