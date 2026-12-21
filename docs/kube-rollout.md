# Rehearse one disposable Kubernetes change

For connected evaluation see [Refresh workloads and rehearse a disposable canary](cluster-relay.md).

Use this engineering workflow after [reviewing a Kubernetes change](kube-changes.md). It exercises one existing, dedicated canary Deployment and restores it even after success. It cannot create a workload, promote it, or address a second workload. Production use is disabled.

## Choose the right mode

- **Controlled demonstration.** `TestControlledDeployment` starts a loopback HTTPS test double with a fixed Deployment, exercises signed approvals, two server dry runs, two conditional writes, readiness checks and receipt verification. It creates fresh temporary keys and a private journal. The demonstration worker sets `KRINO_STAGE_DEMO=1` to receive a signed result plus the ephemeral public key. Treat this as a controlled protocol test. There is no Kubernetes scheduler, live container, scanner or independent signer.
- **Isolated staging.** Only the owner of a disposable test cluster should authorize the worker. Configure a dedicated Linux account and an API endpoint served locally on IPv4 loopback. Never point a proxy, forwarded port or tunnel at a production API. Verify the endpoint, tenant, test-only isolation and live object before approving. A local address cannot independently prove isolation. The worker uses no kubeconfig, ambient credential, proxy or redirect.

## Prepare the lab

1. Enforce restricted admission, egress isolation and quotas outside Krino. Use a dedicated namespace named `krino-trial-<tenant>` and a single-replica apps/v1 Deployment with metadata label `krino.dev/disposable: "true"`. Exclude it from customer traffic, autoscaling, GitOps reconciliation and other writers. The controller must already report the current revision healthy.
2. Configure one regular Linux container, a fully qualified digest-pinned image, liveness and readiness probes, explicit non-root execution, no privilege escalation, no privileged mode, dropped ALL capabilities without additions, a RuntimeDefault or Localhost seccomp profile, CPU and memory limits and no service account token mount. Exclude host namespaces, environment variables, volumes, init containers and ephemeral containers. Require restricted security contexts and resource limits in admission policy even if an input passed the local checks.
3. Restrict the worker to **get and patch** on the single Deployment. The read-only assessment identity never receives either new grant. The minimal rule below belongs in a namespaced Role for this isolated worker. A patch verb is powerful. Independently enforce acceptable changes and verified images at admission.

```yaml
apiGroups: ["apps"]
resources: ["deployments"]
resourceNames: ["web"]
verbs: ["get", "patch"]
```

4. Obtain the exact JSON of the current Deployment including UID, generation and resourceVersion. Only use a sanitized, non-secret-bearing lab workload. Generate the review on those exact bytes with a **different** candidate image digest and optional hardening. Any change in identity, source or resource version requires a fresh review. Confirm both image and platform signatures, prior image availability, traffic isolation and the recovery impact separately.

## Worker contract

Use absolute file paths. Give the worker only its owner-private mode 0600 input files and a persistent private mode 0700 journal directory on a filesystem supporting exclusive creation and directory sync. Mount inputs read-only. Configure a short-lived token with the above permission. Keep the approval keys outside the worker.

The public review configuration contains an `authority` object. It includes `tenant`, `deployment`, `server` (exactly `https://127.0.0.1:<port>` on ports 1024–65535), `certificate_sha256` (lowercase SHA-256 of the TLS leaf certificate in DER), and three distinct Ed25519 public keys named `stage_key`, `recovery_key` and `recorder_key`. Use standard base64 of 32 raw bytes per key. The certificate must also chain to the configured CA and cover the loopback IP.

The worker configuration adds four private fields alongside `authority`:

| Field | Content |
| --- | --- |
| token | Scoped short-lived bearer token |
| ca | Standard base64 of the trusted CA PEM bytes |
| recorder_seed | Standard base64 of the private 32-byte Ed25519 recorder seed |
| journal | Absolute path of the dedicated persistent journal |

The private request contains `original` (standard base64 of exact JSON bytes), `review` (complete ChangeReview object), and `expires` (Unix seconds UTC). Allow 180 to 900 seconds remaining at submission. Recompute the public approval messages on each signer's trusted machine.

```sh
umask 077
krino stage-workload --messages --config "$PUBLIC" --request "$REQUEST" > "$MESSAGES"
```

Check the static proposal hash, controller UID, server, key pins, tenant and expiry against independently held records. The messages are standard base64. Each approver signs their own **decoded bytes** with Ed25519, without appending a newline. The stage approver signs `stage` and the recovery approver signs `recovery`. Insert their standard base64 signatures in the request as `stage_signature` and `recovery_signature`. Either missing signature stops the request before network access.

Only on the authorized isolated worker, retain stdout even on a nonzero exit.

```sh
umask 077
krino stage-workload --config "$WORKER" --request "$REQUEST" > "$RECEIPT"
```

The worker consumes each approval once before the first request. Keep journal entries through approval expiry and the audit retention period. The API uses GET and JSON Patch with strict field validation. The dry run and corresponding write share identical patch bytes, including UID, generation and resourceVersion tests. A changed admission result, stale controller, unexpected spec or missing readiness evidence prevents a passing disposition. Each stage has a 60-second budget. Interrupting a trial after a possible write still allows bounded, pre-authorized recovery. Abrupt worker loss or power failure requires the administrator to reconcile the disposable workload manually. Never erase a claim to retry.

## Verify results

Use `kube.VerifyRollout(receipt, recorderPublicKey)` with a separately pinned key and compare tenant, workload, container, source, candidate, proposal and decision against the authorized exercise. The decision hash covers the exact stage message followed by both raw signatures in stage and recovery order. Archive the request, public authority, receipt and approval records under the site's evidence policy. Never archive worker credentials.

| Disposition | Meaning |
| --- | --- |
| dry-run-failed | No live write was attempted. Recheck source, admission, connectivity and baseline health. |
| recovery-required | A write may have occurred. Isolate the canary and reconcile it under separate approval. Never overwrite a concurrent change. |
| failed-recovered | Candidate health or submission was unconfirmed. The approved original spec and controller health were observed again. |
| passed-recovered | Both revisions passed the controller checks and the original spec was restored. |

Missing receipts are inconclusive. Controller availability cannot establish application transactions, image contents, vulnerability closure, independent qualification or release authorization.

Run `go test -count=1 -run 'TestDisposableRollout|TestControlledDeployment' ./pkg/kube` to reproduce the local checks. Add `-artifacts -outputdir=/absolute/private/path` to retain the controlled fixture, public verification key and receipt. No private key is exported.

## Compare a receipt in the console

As the local analyst choose the Kubernetes project type. Submit the original
deployment, expand **Preview a workload change** and repeat the exact container,
digest and hardening choices. Under **Check a signed staging receipt** choose
the original signed JSON and enter the Ed25519 **public** key in hex from a
separate trusted source. For a 32-byte raw recorder public key use
`od -An -tx1 -v recorder.pub | tr -d ' \n'`. Never supply a signing key.

The optional fields of `POST /local/project` are `receipt` (base64, at most
8192 decoded bytes) and `recorder` (64 hex digits). Both require an authorized
change review. Success adds the signed result fields and the supplied key to
the comparison. Keep the original envelope for reverification. A malformed
request returns 400. A bad signature, tenant other than local, or mismatch of
workload, container, source, proposal or candidate returns 422. A signed failure
is still a failure. A valid historical receipt makes no assertion about present
cluster state. This endpoint has no cluster credentials or deployment authority.

## Guard related policy resources

For an isolated canary, both approvers can bind the decision to up to eight reviewed namespace resources. Before signing, add an optional `related` array to the authority. Each item needs `kind`, `name`, `uid` and `resource_version` copied from the exact reviewed object. Allowed kinds are Role, RoleBinding, ServiceAccount and NetworkPolicy. The trial namespace is fixed by the authority. Grant the worker only the extra `get` verb for the specific resource names required. No policy, grant or identity writes are performed.

The worker checks these identities before staging, again after server dry-run and before the actual patch, after a healthy candidate and after a healthy restore. A missing, deleting or changed object before submission blocks the candidate. Later drift prevents a passing disposition. The separately approved, guarded Deployment reversal remains available. A restored Deployment with unconfirmed policy state still requires intervention. The signed receipt includes a digest of the ordered pin list and phase results, displayed alongside the application checks. A false result can mean a check did not run. Compare the digest with the approved record before use. These reads do not create a cross-resource transaction, calculate effective permissions or establish enforcement by a network plugin.
