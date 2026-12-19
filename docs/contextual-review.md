# Contextual vulnerability review

The registry workflow reads saved evidence. A signed pod observation and a separate review can add one deployment context to one authorized registry association. They cannot grant access to a repository, sign scanner output, close an issue or initiate a change. No database migration, AI provider, deployment controller or network call is needed.

## Follow a finding

1. Run `./quickstart.sh` as an unprivileged user and sign in locally. Follow [registry profiles](registry-profiles.md#follow-a-finding) for an authenticated reader and a profiled single-image association. Default quickstart has no trusted registry or workload credentials.
2. Open the repository, tag and exact platform manifest. Choose a saved capture, component and advisory. The report priority in the repository summary remains the original observation. The detail shows urgency for this placement, the evidence and the next decision.
3. Open **Why this priority**, **Potential consequences and conditions**, and **Defensive measures to evaluate**. Compare the scanner sources. No deployment evidence means unknown exposure. No activity in a time window cannot establish that code is unused.
4. Review the campaign, change risk, holds, verification and recovery requirements. Open **Review task** for assignment, deadlines, an expiring exception or a request for testing. The original tenant ledger and fleet SLA policy still govern these records. Placement urgency and holds are calculated for the scoped report and task card. They do not rewrite the original assignment, deadline, fleet-wide ordering or any other deployment.
5. Export the linked assessment JSON privately to retain the review digest, verification time and interpretation. Retain the signed files separately. Reopen after a change. Historical tag mappings remain available as evidence. A smaller current count cannot establish closure.

## Provision a disconnected review

Use the existing authenticated operator export, the approved pod policy, an independent organization reviewer and a trusted local administrator. Never provide signing keys to a worker. Provision files only through the controlled volume administrator on the existing processor's read-only peer volume, under `/peer/context`. The browser cannot upload trust anchors. Do not mount a host directory or grant a scanner write access.

1. Obtain the current association from the authenticated image history. Restrict this installation to the local tenant. Verify the link ID, registry ID, authority, repository, manifest, platform and snapshot hash. Check the pod UID, container status image ID, container name, deployment revision and platform against authorized observations. Reject an index digest, a mutable tag or an ambiguous runtime mapping. Record the supporting evidence reference. The pod collector establishes membership of a digest in a pod. The reviewer must independently check container placement, configuration and business facts.
2. Verify the policy's operator key fingerprint against the approved cluster, namespace, scan or schedule UID, generation and application. Verify the raw inventory and detached Ed25519 signature with that policy. Create a review following [WorkloadReview, ContextScope and FindingReview](../pkg/report/context.go). Use schema `krino.workload-review/v1`, UTC RFC3339 timestamps and lowercase SHA-256 hex of the exact inventory, policy and assessment snapshot. Review after both observations. Expiry must be within 24 hours. Unknown optional facts should be omitted. The administrator must verify the current policy and inventory independently before activating any bundle.
3. Use `internet`, `cluster`, `local` or `none` only for evidenced exposure. Record effective grants, service relationships, criticality and authorized classification without secrets or records. If configured, `public_epss_threshold` may tighten the default of 0.5 to any positive value below it. Observations of dependent services and direct or transitive dependencies are reviewer-supplied. No dependency inference runs from application names.
4. For a finding, match its exact component ID, installed version, advisory and unanimous ecosystem, distribution, platform and stream. Include the evidence reference and rationale. A vendor backport disposition requires the source package and source version and a fixed-build determination. Validate vendor signatures, package identity, advisory revision and stream outside Krino before signing. OpenVEX requires the exact imported document hash and a single matching product statement under 24 hours old. The review establishes authorization of the statement for this scope. It does not verify the publisher's signature. Mitigation requires a tested control and test evidence reference. Restrict the reviewer key to authorized assessors.
5. Sign the exact JSON bytes with a separate Ed25519 key. Encode the six binary fields of `WorkloadBundle` in standard padded base64. The following example assembles reviewed inputs in a private directory. The detached signatures are raw 64-byte values. Keep the reviewer public key in canonical PKIX PEM.

```sh
umask 077
python3 - "$LINK" <<'PY'
import base64, hashlib, json, pathlib, sys, uuid
link = str(uuid.UUID(sys.argv[1]))
files = dict(document="review.json", signature="review.sig", policy="policy.json",
             inventory="pods.json", inventory_signature="pods.sig", operator_key="operator.pem")
raw = {k: pathlib.Path(v).read_bytes() for k, v in files.items()}
data = json.dumps({k: base64.b64encode(v).decode() for k, v in raw.items()}).encode()
digest = lambda x: hashlib.sha256(x).hexdigest()
pathlib.Path(link+".json").write_bytes(data)
pathlib.Path(link+".current").write_text(digest(data)+" "+digest(raw["inventory"])+"\n")
PY
```

6. Install the independently trusted `reviewer.pem` and `<link>.json` first. Compare both hash pins against approved bytes before atomically activating `<link>.current` last. Restrict files to the authorized processor identity and administrator. Retire the current file before any configuration, role, policy, trust or workload change. Renew only after reobservation. The filesystem administrator is trusted against rollback. No runtime watch or automatic revocation feed exists. The displayed review expires at the earliest applicable registry, inventory, policy, VEX or reviewer cutoff. Reauthorization occurs on reads. Close previously opened views after revocation.
7. Keep earlier bundles and exported decisions in access-controlled audit storage. Replacing a pin does not delete the original assessment. Wrong links, invalid signatures, missing keys or expired evidence leave original claims accessible only under their existing permissions. A mismatched finding rejects the entire review. Maximum bundle size is 6 MiB, with 128 KiB for the review and up to 128 findings. See [tests](../pkg/report/context_test.go) for exact generated examples.

## Interpretation and regression

The existing report rank is the floor. Each observation is evaluated separately through the asset graph, prioritization policy and fast lane. A high CVSS or KEV signal can prompt urgent investigation even with no confirmed exposure or repair. A supported repair requires scope review and a separate qualification process. A role permission does not establish token access. Recommendations draw on the existing Kubernetes practice catalog. OWASP and ATT&CK references guide defensive review only.

Run `go test -count=1 ./pkg/report ./cmd/krino-local ./internal/console`. Placement tests use ephemeral keys, synthetic evidence, a shared vulnerability with two exposure conditions, stale and superseded evidence, cross-scope attacks, reviewed backports, VEX mismatches, conflicting fixes and a scoped control. Campaign replay covers exception expiry. Run `scripts/test_platform.sh` on a disposable PostgreSQL host and `scripts/test_evaluation.sh` in a separate clean disposable rootless checkout per the evaluation guide. The latter resets evaluation data. Repeat against genuine authorized workload and vendor evidence under independent administration before accepting the feature.

[Review a proposed repair](repair-plans.md) describes optional signed support, source and seccomp references, preview limitations and campaign checks.
