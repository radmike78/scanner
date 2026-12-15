# ADR 001 · Preserve evidence and separate decisions from explanations

**Proposed · 2026-12-15 · Detection and platform security review**

## Context

The CLI computes a score, a brief and an SSVC decision. The portfolio ranks submitted observations and compares coverage. A high score can coexist with missing local evidence. An imported VEX claim, a stale control and a passive observation have different scopes. The assistant already produces a bounded context pack.

## Decision

Use the existing Go packages and add the [scoped decision record](../governed-remediation.md#evidence-and-exploitability) at their integration boundary. Retain signed source bytes, policy revisions, observed times and the original values behind every projection. Material disagreement opens review. Preserve the earliest applicable deadline. Recompute a new revision on any input or trust change. Gate expansion on the independent scanner milestone.

The assistant consumes only an authorized read projection. Facts and citations must resolve without inference. Removing the model must leave the same urgency, options, test verdicts and workflow permissions.

## Alternatives and consequences

A single blended probability would hide the distinction between global exploitation and local reachability. A second AI ranking service would introduce a competing decision owner. Keeping separate supported claims costs storage and requires explicit discrepancy handling. Cap tenant retention according to policy and preserve evidence under review.

## Review test

Replay a frozen tenant snapshot and policy offline, then disable the model, change one input and replay again. Identical inputs must yield identical decisions. A changed control must invalidate only affected conclusions. Neither a shared feed nor a second model summary adds an independent source.
