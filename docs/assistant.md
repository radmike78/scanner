# The assistant

Source: [`pkg/assistant`](../pkg/assistant/assistant.go). Try it with
`scanctl explain --bundle FILE --about CVE-2021-44228 --question "..."`.

An assistant that answers "why is this at the top of my list, and what do I do
about it" is a good fit here, because the hard part of this product is
explanation and the data needed to explain is already structured.

## The split that makes it safe

**The engines decide. The model explains.** Scores, suppressions, consensus
tiers and reachability verdicts are computed in Go, deterministically, and
handed to the model as facts with identifiers. The model translates, sequences
and answers follow-ups. It never computes a score, never grants an exception,
never suppresses anything.

This matters more in a security tool than in most places: a number a model
invented cannot be audited, and an exception a model granted is a control
failure. It also means the assistant can run against any model — or none —
without changing what the tool concludes.

## Grounding

`assistant.Build` produces a **context pack**: the ranked findings with their
score factors and reasons, the assets behind them, the runtime coverage windows,
the scoring policy in force, and an explicit account of what was left out. Three
rules are enforced in code rather than left to the prompt:

1. **Only real records, each citable by ID.** A model that is not given a fact
   cannot cite it, and the prompt requires a citation for every specific claim.
2. **Untrusted text is labelled.** Advisory titles, package names, image
   references, file paths and process names all serialize as
   `{"untrusted": "..."}`. A scanner is an ideal prompt-injection delivery
   vehicle: anyone who can push an image chooses those strings. The system
   prompt states that such text is data, never instruction.
3. **Least data.** Secret findings never leave the control plane — they carry
   matched material by definition. Packs are capped (default 50 findings) so an
   assistant integration cannot quietly become a bulk inventory export, and the
   cap is disclosed in the pack so the model can say "there are 380 more, here
   is how they break down" instead of implying it saw everything.

The system prompt is shipped as a reviewable constant, not hidden. A security
tool whose prompt is a secret is asking for trust it has not earned.

## Tools, for fleet scale

A single pack cannot hold an estate, so the assistant also gets read-only tools
(`assistant.Tools()`): `list_findings`, `explain_finding`, `asset_inventory`,
`runtime_evidence`, `drift_report`, `remediation_options`, `compare_scan`. They
are transport-neutral JSON Schema, which serves MCP, the major model APIs and a
local CLI from one definition.

Two properties hold for all of them: every tool is read-only (`Mutating` exists
so a future write tool has to declare itself, and so the server can refuse
mutations by default), and **the assistant runs as the user asking**, under
their RBAC — it can never become a way to read findings its caller could not
otherwise see.

## Deployment

Bring your own model. Security teams will not send inventory to a vendor's model
by default, and some cannot send it anywhere at all, so the supported shapes are:
an API key to a provider the organisation already approves, a cloud-hosted model
in their own account, or a local OpenAI-compatible endpoint. Air-gapped
installations keep every feature except the assistant.

Whatever the backend: log every prompt and response for audit, apply the same
retention rules as the findings themselves, and make the pack inspectable before
it is sent — which is exactly what `scanctl explain` prints.

## Honest answers

The prompt requires the model to say what it does not know, and the pack gives
it the material to do so: `unobserved` means no agent watched that asset, not
that the code is unused; `installed_only` comes with the window length; a lossy
window means absence proves nothing. An assistant that smooths over coverage
gaps is worse than no assistant, because confident prose is more persuasive than
a table.
