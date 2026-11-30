# Security policy

Krino reads untrusted input for a living — container images, their package
databases, advisory feeds — and it builds and runs code from the images it
scans. Vulnerabilities in it matter, and we want to hear about them.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub:
open the repository's **Security** tab and choose **Report a vulnerability**.

Include what you can of: the affected version or commit, the component, how to
reproduce it, and what an attacker gains. A minimal image, bundle or command
line that triggers it is the most useful thing you can send.

## What happens next

| Step | Target |
|---|---|
| Acknowledge your report | 3 business days |
| Initial assessment and severity | 10 business days |
| Fix released for a critical or high issue | 30 days |
| Fix released for a medium or low issue | 90 days |

We will keep you updated, credit you in the advisory unless you ask us not to,
and agree a disclosure date with you. Confirmed vulnerabilities are published
as GitHub security advisories with a CVE ID and CWE classification.

If a vulnerability in Krino is being actively exploited, we handle it under the
EU Cyber Resilience Act's timeline for actively exploited vulnerabilities: an
early warning within 24 hours of becoming aware of it.

## Supported versions

Krino has not had a release yet. Until it does, only the latest commit on
`main` receives security fixes. Once releases begin, this section will list
which versions are supported and for how long.

## What is in scope

Especially welcome, because these are the trust boundaries the design depends
on:

- **Image content reaching a build.** Anything that lets a scanned image's
  package names, versions, user, labels or layers influence the Containerfile
  `krino verify` or `krino autofix` generates, or the commands it runs.
- **Parsing untrusted images and feeds.** Path traversal, resource exhaustion
  or crashes from crafted layers, package databases, lockfiles, OSV archives,
  or KEV and EPSS data.
- **Credentials.** Registry or GitHub credentials reaching logs, scan output,
  bundles or generated files.
- **Privilege.** Any way the default cluster install gains access beyond what
  [deploy/README.md](deploy/README.md) lists, or any way Krino could grant
  itself access an administrator did not.
- **Integrity of results.** Ways to make Krino report an image as clean, or a
  fix as proven, when it is not.

## What is not in scope

- Vulnerabilities **in the images you scan.** Reporting those is Krino's job;
  tell the image's maintainer.
- Already-public vulnerabilities in Krino's dependencies. Report them upstream —
  but do tell us if Krino's use of the dependency makes one exploitable.

## Safe harbour

We will not pursue legal action against research done in good faith that
follows this policy, avoids privacy violations and service disruption, and
gives us reasonable time to fix an issue before disclosure.
