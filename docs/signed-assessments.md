# Review a local assessment selection

Sign in to the local workspace as an analyst or reviewer. Choose **History**, open **Filter and export reports**, then select the rows to include with the search and coverage filters. The count and order on screen define the selection. In **Signed report and coverage**, choose **Prepare signed report**. A later change to the selection clears the displayed report. To include new decisions for the same jobs, prepare it again.

The local processor checks each captured assessment and its decision history. Pending or unsuccessful jobs remain visible. If one of the selected captures cannot be verified, retry after checking the worker and database. The processor refuses the whole report instead of dropping the failed row.

* The first line counts jobs. The same image can occur in several jobs. Do not add those counts to estimate unique vulnerabilities.
* Open a job to see its source digest, recorded observations, scanner outcomes and checks grouped by technology. **Open assessment** returns to that assessment for affected components and recommended actions. For before-and-after review, use the comparison action on compatible jobs in History. Use the separate paired scan for an authorized build and its original.
* Urgent observations and recorded exploitation reports describe the evidence. Neither establishes an incident. The report separates disagreements between engines from conflicting proposed fixes.
* Overdue tasks follow the recorded UTC due dates. Holds and exceptions can overlap. An accepted review decision does not establish that a package was repaired.
* **System health → Vulnerability intelligence** shows the active signed public revision, KEV and EPSS publication dates and a summary of the last twelve transitions observed since this processor started. Missing or expired intelligence cannot clear a risk. Persistent anti-rollback checks remain in PostgreSQL. This view is separate from scanner database status.
* Preparing a new report rechecks eligible inventories against the current approved revision without downloading an image. Pipeline authority and the original input still apply. An unavailable inventory lead count is unknown. A lead is a reason to review the package. It adds no scanner vote. Changed advisory IDs describe observed transitions after the capture, so an empty list after restart is inconclusive.

### Compare revisions across restarts

In **System health → Vulnerability intelligence**, expand **Accepted revisions in this workspace**. The latest twelve tenant records survive restarts. Compare retrieval and acceptance times, signer fingerprints and publication dates. An earlier record does not authorize reuse. When the active revision changes mid-read, refresh the view before exporting. A signed report with active research includes the same ledger snapshot under `accepted_revisions`. Expand **Exploitation history by CVE** and select the identifier to see CISA listing status and FIRST probability at each accepted revision. An unavailable probability differs from zero. Missing records and older entries without saved values remain explicit. The briefing includes the same per-CVE projections under `points`. Changes to advisory evidence, public signals, authority or coverage and expired previous inputs trigger review within the retained window. Recheck older captures separately. These indicators cannot establish that this workload is exploitable. Missing history never counts as a scanner result.

## Save and verify

Choose **Save signed JSON** to keep the original signed payload. Record the local processor key fingerprint separately through a trusted session. The ephemeral key changes when the processor restarts. No private key, approval credential, raw report, operator note or customer name is included. Treat identifiers, counts and inferred relationships as private. CSV repeats job values for each engine group. Print uses the same selection with all job sections expanded. Print and CSV are unsigned derivatives.

With Python 3.11+ and OpenSSL 3, use the source checkout and a separately authenticated fingerprint.

```sh
python3 -IB scripts/verify_briefing.py /private/krino-briefing.json "$TRUSTED_PROCESSOR_KEY_SHA256"
```

The command verifies the exact signed bytes before printing JSON. A different key, modified payload or invalid signature stops verification. This key only establishes continuity with the selected local process. It cannot authorize a deployment, approve a feed or prove independent assessment.

## Local API

The local gateway requires a valid session. Both roles can use GET `/local/briefing-key` and GET `/local/research-status`. POST `/local/briefing` requires the local Origin, JSON content type and `X-Krino-Intent: local` header. Submit one object with a `jobs` array of 1–48 distinct UUIDs from the authenticated local history. Unknown jobs, duplicate IDs, extra fields and requests over 4 KiB fail. The processor never signs arbitrary supplied content. The response contains a raw Ed25519 public key, a `krino.local-briefing/v1` JSON payload and its signature, each base64 encoded. The pin is SHA-256 of the 32 public key bytes. Use the fixed schema to distinguish report signatures from inventory lead signatures. This API does not register a route on a tenant's enterprise console.

## Replacement decisions

For application dependencies, an exact affected version or a closed numeric range corroborated by an approved GitHub advisory and its OSV record can hold a proposed replacement. Range checks require a stable three-part target and fixed boundary. They never create an observation for an unlisted installed release. They never replace distribution evidence. No conflict found means only that the approved inputs did not block the proposal.
