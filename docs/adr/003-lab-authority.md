# ADR 003 · Isolate lab execution from release authority

**Proposed · 2026-12-15 · Operations, change authority and independent security review**

## Context

A test executes untrusted artifacts. The caller may exit during a change. The current console uses separate approvals, a checkpoint and a loopback mTLS lab protocol. The executor's watchdog and actual restoration remain external acceptance obligations.

## Decision

Keep the console as an order client. Use a [disposable lab worker](../governed-remediation.md#isolated-worker-and-approvals) with signed single-use permits, fenced leases and an independent recovery watchdog. Separate staging, testing, assessment and approval identities. Keep deployment under external human control. No automatic merge, production credential, privileged runtime socket or model-issued command is permitted.

## Alternatives and consequences

A persistent worker sharing production credentials would combine untrusted execution and release authority. Caller-only cleanup cannot survive abrupt termination. Disposable environments incur provisioning cost. Unconfirmed restoration consumes capacity until a human clears quarantine. Retain a private incident record and limit retries.

## Review test

Deny self-approval, stale checkpoint, second permit use, credential reuse and forbidden network access. Kill the client during the trial. The watchdog must restore and independently confirm the baseline or quarantine and alert. Verify the service account cannot create a production change, even with an otherwise passing receipt.
