# Brief for an independent security review

Krino has not had an independent security review. This page is what a
reviewer needs to start one: what to look at first, what has already been
tested and how, and where the authors are least sure.

It is written by the people who wrote the code, so it is not a review. Its
purpose is to save a reviewer's first day.

## What to review first

In order of what would do most harm if it were wrong.

| Part | Where | Why it matters |
|---|---|---|
| Sign-in and sessions | `pkg/access`, `cmd/krino/ui_access.go`, `ui_trust.go` | Decides who somebody is |
| SAML | `pkg/access/saml.go`, `xmltree.go` | Signed XML is where SAML implementations break. The signature is checked by `goxmldsig`; Krino decides which signature may count |
| OpenID Connect | `pkg/access/oidc.go` | Krino's own reading and checking of tokens |
| LDAP and Active Directory | `pkg/access/ldap.go`, `ber.go` | Krino's own wire-format reader, fed by a directory |
| Who may do what | `pkg/access/role.go`, `groups.go`, `store.go`, `cmd/krino/ui_people.go`, `ui_admin.go` | The rule that nobody hands out more than they hold |
| Running a fix | `cmd/krino/ui.go` (`fix`, `runFix`), `pkg/playbook` | The one place the console runs a program on the machine |
| Admission control | `cmd/krino/admit*.go`, `pkg/admission` | Says yes or no to what a cluster may run |
| Reading images | `pkg/collect`, `pkg/rpmdb`, `pkg/modelfile` | Parses files an attacker may have written |
| Stored credentials | `cmd/krino/ui_connect.go`, `ui_admin.go` (`keep`), `pkg/integrate` | Registry, cluster and provider secrets on disk |

## What it runs as

- An ordinary user, never root. `krino ui` refuses to start as root unless
  told otherwise.
- It applies no permissions to a cluster or a registry. It prints what an
  administrator would have to grant.
- It publishes and deploys nothing. A fix builds an image in the user's own
  Podman storage.

## What has been tested, and how

- **Unit tests** for every refusal that matters, written as the attack:
  forged and re-wrapped SAML statements, a second signature, SHA-1, a
  planted certificate, an expired one; a help-desk role trying to make an
  administrator; a settings manager re-pointing a provider that
  administrators come through; a browser other than the one that began a
  sign-in trying to finish it.
- **Each rule switched off in turn**, to confirm a test fails without it.
- **Real servers, real browser, non-root**: Keycloak (OpenID Connect; SAML
  three ways), 389 Directory Server (LDAP, LDAPS, StartTLS), Samba Active
  Directory (nested groups, disabled and deleted accounts).
- **Static analysis** on every change: `gosec` with each accepted finding
  pinned to an exact line and a written reason
  (`scripts/gosec-reviewed.json`), and a secrets check over the history.
- **Race detector** in CI.
- **Fuzzing**, briefly on every change, of the directory reply reader, the
  search filter built from a typed name, the XML reader, and the whole SAML
  check.

## Where the authors are least sure

A reviewer's time is best spent here.

1. **`pkg/access/ber.go` and `ldap.go`.** A hand-written BER reader. It is
   memory-safe by language, so the likely failures are a panic or a hang on
   a malformed reply, and a filter built wrongly from what somebody typed.
   It is fuzzed for a few seconds on every change (`pkg/access/fuzz_test.go`),
   which is a smoke test, not a campaign.
2. **`pkg/access/oidc.go`.** Hand-written token checking: algorithm
   allow-list, key selection by `kid`, issuer, audience, nonce, expiry.
3. **The shape checks before `goxmldsig`** in `saml.go`. The library has
   had signature-bypass advisories of its own; the checks are there so that
   a future one is harder to reach. Whether they are complete is a question
   for someone who attacks SAML for a living.
4. **Sessions are in memory** and the first administrator's console on one
   machine uses a one-time link. Look at what a second local user on the
   same machine can reach.
5. **Outgoing requests an administrator can cause**: reading a provider's
   metadata by address, checking an integration, and (where configured)
   alerts and tickets. Look for a way to reach an address that should not
   be reachable from the Krino machine.
6. **The fix runner.** The playbook is generated, not supplied, and runs as
   the Krino user. Look at everything that reaches its arguments.
7. **Archive and package readers** in `pkg/collect` and `pkg/rpmdb`: size
   limits, path handling, and time spent on hostile input.

## What is out of scope today

- The older evaluation console (`cmd/krino-eval`, `krino-local`,
  `krino-platform`, `internal/console`). It is a separate system with its
  own threat model in [threat-model.md](threat-model.md).
- The scanners Krino can read results from (Trivy, Grype, Clair).

## What the authors would like back

- Findings with a way to reproduce each.
- For sign-in: a plain statement of whether it is fit to put in front of a
  company's identity provider, and what would have to change if not.
- Anything in this brief that turned out to be wrong.

Vulnerabilities found outside a commissioned review go through
[SECURITY.md](../SECURITY.md).
