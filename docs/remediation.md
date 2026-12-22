# Fix plans, not fixed versions

Source: [`pkg/remediate`](../pkg/remediate/remediate.go).

The standard output of this category is `openssl-libs 3.0.7-18.el9 — fixable in
3.0.7-19.el9`. That sentence contains everything the scanner knows and almost
nothing the developer needs. It does not say what changed between those
versions, whether anything they run touches the part that changed, whether the
upgrade brings new vulnerabilities with it, or what to do when upgrading is the
thing that breaks production. The developer finds all of that out by shipping
it, which is why "just upgrade" tickets sit in backlogs.

A fix here is a set of options, each with a compatibility verdict, its evidence,
its consequences, and the steps that would prove it before anyone merges.

## The compatibility verdict

| Verdict | Means | Typical evidence |
| --- | --- | --- |
| `mechanical` | Cannot change behaviour by construction | distro backport inside the same upstream version, soname unchanged |
| `low` | No interface was removed | patch/minor release with no removals |
| `review` | Interfaces changed; whether it matters depends on your call sites | removals with no symbol-level evidence, or a vendor-documented defect |
| `breaking` | A declared incompatible change, or one you demonstrably use | major version, changed soname, a removed symbol your code calls |
| `unknown` | The evidence needed to judge is missing | no version-delta, soname or symbol data |

Two rules keep this honest. **Missing evidence is `unknown`, never `low`** — a
scanner that guesses "safe" and is wrong costs more trust than one that admits
it cannot tell. And **`unknown` ranks worse than `review`**, so a vendor's
published known issue never softens a verdict; it can only harden one.

## Where the evidence comes from

- **Distro packaging policy.** A backport within the same upstream version, with
  an unchanged `DT_SONAME`, is ABI-stable by policy — nothing linked against it
  needs rebuilding. This is the single most common upgrade in a container and
  the one existing tools describe worst: they report the CVE, propose the bump,
  and never mention that the packaging guarantees compatibility.
- **Version semantics and symbol diffs.** Major/minor/patch, plus the symbols
  actually removed between the two artifacts.
- **Runtime evidence — the part nobody else has.** The agent already knows which
  libraries load and, where symbol-level analysis applies, which symbols are
  called. So "this major upgrade removes 14 symbols, none of which appear in the
  code paths we observed running" turns a `breaking` verdict into `review`, with
  the reasoning attached. The same evidence that ranks the finding de-risks the
  fix.
- **Vendor known issues.** Microsoft publishes them with every cumulative
  update; distros carry them in errata. A documented defect in the fix outranks
  any inference this tool makes.

## Consequences, stated before the merge

Alongside the verdict: how many new findings the fixed version brings with it
(upgrading into a worse position is common and nobody reports it), what
transitive dependencies it pulls in, whether it needs a reboot and therefore a
maintenance window, and every known issue the vendor published.

## Options, not an ultimatum

"Upgrade or accept the risk" is a false choice. Depending on evidence, a plan
can also contain:

- **Remove the package.** Offered only after long, clean, positive coverage
  showed nothing ever loaded it — and it still says out loud that startup, cron
  and error paths may not have been exercised. Deleting an unused component is
  usually smaller than upgrading it, and it removes the finding permanently
  rather than until the next advisory.
- **Change what installs it at runtime.** Drift has no rebuild remediation.
  Telling someone to rebuild a package that a startup script installs is advice
  that silently does nothing.
- **Mitigate.** Drop the host privilege, narrow the exposure. Never *recommended
  over* a real fix — hiding an exploitable component is a stopgap, and
  presenting it as the answer is the same trick as ranking on CVSS. When the
  only real fix is breaking, the fix still leads and the mitigation is offered
  explicitly as cover while it is prepared.
- **An expiring exception.** When nothing is fixable, an owner, a justification
  and an expiry date is an answer. Leaving it to be re-triaged every week is not.

## Or just build it and see

Any option the scanner can apply itself is marked testable, and
`krino verify --finding CVE-…` builds the candidate image with Podman, runs it
unprivileged and reports what happened — including what broke and why. That is
the difference between telling someone a version number and handing them a
Containerfile they can merge. See [fix-verification.md](fix-verification.md).

## Proving it before a human merges

Every plan ends with verification steps, marked automated or manual:

1. Build the candidate.
2. Re-scan it — confirm this finding is gone, and report anything the upgrade
   introduced.
3. **Compare against the runtime baseline.** Start the candidate and check it
   still executes the same binaries, loads the same libraries and opens the same
   sockets as the recorded baseline. This is the step only a tool with a runtime
   agent can offer, and it catches the class of regression a test suite misses.
4. Run the workload's own tests, where interfaces changed.
5. Stage the rollout, for OS updates.

Where there is no runtime coverage, the plan says so — "behavioural regressions
will not be caught here, deploy behind a canary" — instead of quietly dropping
the step.

## In the assess report

`krino assess` lists these options for every fix, smallest change first, and
`--ansible DIR` writes playbooks for the ones it can carry out. See
[fix-options.md](fix-options.md).

## What is not built yet

The planner consumes candidate metadata; the collectors that produce it (soname
extraction, symbol diffing, changelog and known-issue ingestion, the sandboxed
dry-run builder) are on the [roadmap](roadmap.md). The model and its rules exist
and are tested, which is the part that decides whether the rest is worth
building.
