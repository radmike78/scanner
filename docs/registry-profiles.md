# Registry inventory and assessment profiles

**Two operations have different evidence.** Registry sync performs authenticated HTTPS metadata reads. It records tag bindings, manifest digests and platforms. An assessment profile processes authorized **saved scanner reports**. Neither operation executes an image or discovers live vulnerabilities. Keep the [S0 handoff](s0-acceptance.md) open.

## Prepare a reader policy in the console

Sign in as analyst, open **Integrations → Prepare a registry connection**
and enter a lower-case ID, HTTPS host without the scheme, interval and scope.
Use exact paths for limited access. The optional listing modes below may
expose other repository names. Choose **Validate and download policy** for
a one-connection `connections.json` using tenant `local`. The server validates
the policy structure without connecting or reading credentials. No secrets
or local paths are accepted as input. This file contains sensitive names.

An administrator must review the host, listing scope and interval. In the
reader's private directory, install the referenced `<id>.pem` CA bundle and
`<id>.json` manifest credential. Vendor APIs also use a distinct
`<id>-list.json` credential. Follow the protected reader steps below. Keep
existing connections when adding an entry. Verify the first connected
capture before authorizing transfers.

## Install and connect

Run the [platform provisioning and backup procedure](platform-storage.md) with PostgreSQL 15+ and the current schema. Stop old clients, rehearse restore, run `bin/krino-platform migrate --config "$OWNER"`, then upgrade clients together. Use the tenant manager for intake, a separate worker for decoding and a reader for export. The platform image includes the registry client and license notices. It has no system trust bundle by default. Supply a private CA file including the required roots.

On a trusted, egress-restricted reader, create a private directory (0700) and owner-only regular files (0600) using absolute paths. One manager and connection policy per tenant. Grant only tag list and metadata pull access to the approved repositories. Add catalog access only for explicitly authorized enumeration. Keep push credentials elsewhere. Example `connections.json` for the billing tenant follows.

```json
[{"id":"east","tenant":"billing","host":"registry.example:5443",
  "catalog":false,"repositories":["payments/api","payments/ui"],
  "credential_file":"/run/private/east.json","ca_file":"/run/private/ca.pem",
  "requests_per_second":5,"page_size":50,"interval_seconds":900}]
```

- Add entries for other registries. Use one ID per authority and a unique lower-case ID per connection. Up to 16 per tenant. The first recorded authority binds the ID. Connection policy and credential references stay on the reader. PostgreSQL retains the latest 32 dated captures per ID, including failures. A capture can include sensitive repository names.
- Provision a credential file with the exact `host` and either `username` and `password` (including robot credentials), or `token` for an existing bearer token. Alternatively, replace `credential_file` with `pull_secret` pointing at a securely staged, host-scoped Docker config or Kubernetes pull secret. Stage a private regular file rather than following a projected symlink. Omit credentials only for authorized anonymous access. Rotate files atomically before the next poll. Revoke access at the issuer and disable the timer to stop polling.
- With `catalog:false`, names are exact. With `catalog:true`, the server can return its whole readable catalog. Only exact names or descendants below the listed paths are retained and queried. Use manual mode for private catalogs. Restrict DNS and outbound connections at the reader. No proxy, redirects, challenge-selected endpoints, cloud identity broker or credential helpers. No vendor certification is implied.
- Use a TLS 1.2+ endpoint. Only SHA-256 manifest identities are supported. Krino checks the manifest, child descriptors and configuration digest/size, records index and platform separately and never downloads layers here. This provides metadata integrity within the registry trust boundary. It cannot establish publisher authenticity or application safety.

```sh
umask 077
bin/krino-platform registry-sync --config "$MANAGER" --input "$PRIVATE/connections.json"
bin/krino-platform registry-list --config "$READER" > "$PRIVATE/latest.json"
bin/krino-platform registry-list --config "$READER" --registry east > "$PRIVATE/east-history.json"
```

Invoke sync from an administrator timer every minute. Each ID has a transactional lock and its own 60–86400 second minimum interval. Failures also advance the next poll. A crash before commit rolls back. Catalogs are processed serially per invocation. Keep aliases in history and compare each tag across completed captures. A changed digest needs new evidence. A [signed tag notification](#signed-tag-notifications) can request the same bounded reconciliation.

**Troubleshooting.** `connected` means the requested metadata was read. `empty` means no matching catalog entries. For `authentication_failed` (401) check credential validity and token protocol. For `forbidden` (403) check list rights or use approved manual scope. `configuration_error` includes private file or CA issues. `unavailable` includes TLS and transport failures. Inspect individual repositories on `incomplete` and reduce scope for page, timeout or size limits. Sync exits nonzero on an incomplete or failed discovery. `not_due_or_busy` means no new health check was made. Review timestamps before relying on any historical result.

## Signed tag notifications

On a Linux reader, use `registry-event` for a private, signed delivery from an approved registry bridge. The bridge must authenticate the provider event and map one exact tag to the agreed subscription. Provisioning the bridge and transporting its files are site responsibilities. Keep the timer running for missed, delayed or concurrent events.

1. Review the complete `connections.json` above. Use `catalog:false` and list the exact repository. An accepted notification polls **all configured repositories in that one connection**. Preserve the full scope to avoid replacing a catalog with a partial view. Use `sha256sum "$PRIVATE/connections.json"` to pin the exact file. Share only the scope fields below with the bridge.
2. Install an operator-controlled `subscription.json` in the private reader directory. Replace both placeholders. Enroll the bridge's dedicated 32-byte Ed25519 public key as unpadded base64url. Confirm its identity separately. Keep the signing key off the reader. Create an empty persistent ledger directory once, owned by the reader with mode 0700 under a trusted parent. Use one ledger across subscriptions and key rotations for this tenant.

```json
{
  "schema":"krino.registry-subscription/v1",
  "scope":{"issuer":"billing-ci","tenant":"billing","registry":"east",
           "host":"registry.example:5443","repository":"payments/api",
           "tag":"release","connections_sha256":"<64 lowercase hex digits>"},
  "ed25519":"<bridge public key>",
  "ledger":"/var/lib/krino/billing/registry-events"
}
```

3. For each change the bridge signs the exact bytes of a UTF-8 JSON file like this one with a fresh ID, matching scope and current timestamps. Supply a detached 64-byte binary signature. The reader accepts up to 4096 bytes each for the subscription and notification. Times are Unix seconds with `issued <= now < expires` and a maximum lifetime of 300 seconds. Issuer, delivery ID and tag each match `^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`. Extra or duplicate fields fail verification. Any connection file edit requires a new reviewed pin on both sides.

```json
{
  "schema":"krino.tag-changed/v1",
  "scope":{"issuer":"billing-ci","tenant":"billing","registry":"east",
           "host":"registry.example:5443","repository":"payments/api",
           "tag":"release","connections_sha256":"<64 lowercase hex digits>"},
  "id":"push-1280","issued":1800000000,"expires":1800000300
}
```

   For example, on an isolated bridge with the approved private key and a completed event, use `openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in event.json -out event.sig`. Preserve all bytes, including a final newline if present.

4. Have the reader stage the two files in a fresh private delivery directory as 0600 regular files. The bridge must have no write access to reader policy, credentials or the ledger. Use fixed operator-selected paths on the reader.

```sh
bin/krino-platform registry-event --config "$MANAGER" \
  --input "$PRIVATE/connections.json" --policy "$PRIVATE/subscription.json" \
  --event "$DELIVERY/event.json" --signature "$DELIVERY/event.sig"
```

Review the returned connection status and latest captures as for `registry-sync`. Admission consumes the ID permanently per tenant and issuer **before** polling. Every accepted delivery reserves one private file containing the event hash. Even a failed poll, a crash or `not_due_or_busy` can leave a consumed ID. Use the normal timer or a due manual sync for recovery. Protect and back up the ledger separately from PostgreSQL. Never clear or roll it back to retry. Require exclusive file creation and durable directory sync, budget storage and inodes, and rate-limit deliveries upstream. Separate ledger copies cannot deduplicate each other. Stop delivery if the ledger is missing or damaged.

A signature authenticates a notification only. Registry metadata determines the observed digest. A notification cannot supply credentials, a manifest, a grant or a scan request. Only a separately [authorized schedule](approved-images.md#automatic-checks-in-the-local-evaluation) can dispatch from these observations. The scheduler still checks the active owner, matching capture and approved successor. An unchanged or unexpected tag never authorizes a different image. Disable event delivery and remove the subscription to revoke the bridge. Existing schedules and the normal timer are separate controls.

Exercise rejection and concurrent replay with `go test -race ./cmd/krino-platform -run '^TestRegistryEvent'`. Run `scripts/test_platform.sh` for the disposable PostgreSQL and TLS registry exercise including tenant isolation, poll spacing and one approved successor. These checks use generated keys and a local registry fixture.

## Pinned registry token service

For registries that issue short-lived pull tokens through the [Distribution token protocol](https://distribution.github.io/distribution/spec/auth/token/), configure the exact HTTPS issuer and service name supplied by the administrator. Use a dedicated read-only `credential_file` with either manual repository names and `catalog:false` or an explicitly scoped project catalog below. Never use token exchange with a global catalog. Add the following field to **both** the connection and the private credential file.

```json
"token_service": {"url":"https://registry.example:5443/service/token","service":"harbor-registry"}
```

Keep the registry authority in the credential's `host` field. Supply `username` and `password` there for the read-only service account. Never include an existing bearer, a pull secret or credentials in the connection JSON. The connection and the credential must name identical issuer and service values. A new endpoint requires review of both files and, for acquisition, a fresh transfer policy pin. An ordinary password rotation changes only the private credential. Trust the TLS chain for each approved authority. Restrict egress to exactly those services needed by the reader.

The reader sends Basic credentials only to that configured token endpoint. It asks for `repository:<exact name>:pull` and uses only the returned bearer on the registry. The issuer must enforce the identity's permissions and issue appropriately restricted tokens. Krino never follows a challenge realm or retries with broader access. No catalog wildcard, issuer query parameters, proxy, browser credential entry or anonymous fallback. Token responses are capped at 32 KiB. Each token request uses the existing request count, time and rate budgets. The client can reuse one unexpired token within one repository and operation. If a reused bearer is refused with HTTP 401, the client can exchange it once per operation with the same pinned issuer and exact scope, then retry the original GET within the existing request budget. A fresh bearer denial ends the request. The client never consults a challenge endpoint. A new poll or transfer reads the credential again. Invalid or expired responses stop that request. A 403 reports forbidden access. Unexpected redirects and oversized responses report incomplete coverage.

| Deployment | Configuration to verify with the issuer |
|---|---|
| Harbor and compatible project registries | Match the project path, robot identity, service name and token endpoint. The sample above is illustrative. |
| Quay, Nexus and Artifactory | Use the externally published Distribution endpoint and deployment-specific token URL and audience. Basic-only sites can retain the direct mode. |
| Docker Hub | For a permitted network, verify the registry authority `registry-1.docker.io`, issuer `https://auth.docker.io/token`, service `registry.docker.io` and exact namespace such as `library`. Enter a full repository name. |
| ECR, ACR and Artifact Registry | Provision a supported short-lived credential using approved external identity tooling. Rotate before expiry. No cloud credentials or token minting authority are needed in Krino. |

Use `go test -count=1 -race ./pkg/registry` to exercise two disposable TLS endpoints, per-repository tokens, separate transfer grants, credential rotation, invalid scopes, rejection of challenge destinations and revocation. These tests establish protocol behavior only. Vendor interoperability and cloud identity integration require separate evaluation.

## Harbor and Quay project catalogs

When a global catalog is unavailable, a reader administrator can authorize listing a finite set of Harbor projects or Quay namespaces. This permits enumeration and metadata reads for **all repositories under each named project**, including nested repositories and future additions. Use manual selection for a smaller scope. Transfer still requires a separate exact grant and `catalog:false`.

Example connection fields to replace the manual selection in a reader policy follow. Keep the registry host, CA, limits and separate manifest credential in place.

```json
{
  "catalog": true,
  "catalog_api": "harbor",
  "catalog_credential_file": "/run/private/east-list.json",
  "repositories": ["payments"]
}
```

For Harbor, provision the private list file with `host`, `catalog_api` set to `harbor`, and a project robot's `username` and `password`. For Quay, set both API fields to `quay` and provide only `host`, `catalog_api` and the project API bearer `token` in the list file. Give this identity only the rights needed to list the authorized projects. Keep the separate registry read credential in its previous format. Rotate these credentials separately. A credential labeled for the catalog cannot be used as a registry login.

The reader uses the same pinned HTTPS origin, TLS validation, deadlines and request budget. Harbor uses the v2.0 project repositories API with numbered pages. Quay uses the v1 repository API with a namespace and an encoded continuation token. No response can choose an endpoint. Each project is limited to 32 pages. Quay controls its own page size. At most 256 unique repositories may be returned across projects. Invalid, repeated or out-of-scope records and inconsistent counts stop enumeration before any tag or manifest queries. Only the exact returned names enter repository token selection. A global catalog is never a fallback.

A 429 response with an explicit HTTP date or seconds in Retry-After permits a single retry up to three seconds later. It consumes another request and respects the configured rate and deadline. Longer delays, missing headers and a second throttle end this operation as incomplete. Use a longer polling interval for persistent throttling. Explicit BuildKit attestation descriptors with an unknown platform and an in-index image subject are omitted from runnable images. The reader does not verify those attestations. Malformed or orphan descriptors result in incomplete coverage.

Run `go test -race -count=1 ./pkg/registry` to exercise both protocols against disposable HTTPS handlers, including cross-project rejection, pagination, separate tokens, throttling and attestation handling. These are protocol tests, with commercial deployments still to be qualified.

## Scoped vendor and cloud inventory

Use the same private reader policy with `catalog:true` and a **separate** `catalog_credential_file`. Keep `host` as the immutable Distribution authority. The list credential's `host` is the exact `catalog_host` (defaulting to the registry authority), with the matching `catalog_api`. Both services must validate under the approved TLS roots. The policy supplies all endpoints. Set the fields below alongside the ID, tenant, read credential, CA, page, rate and interval settings above.

| catalog_api | Policy fields | Catalog login and operation |
|---|---|---|
| nexus | Set catalog_project to the Docker repository key. Set catalog_host if REST uses another port. | username and password for the components API. Krino follows encoded continuation tokens and checks repository and format. |
| artifactory | Set catalog_project to the Docker repository key. Configure distribution access by dedicated hostname or port. | username and password or bearer token for the Artifactory Docker catalog under /artifactory/api/docker. Pages advance by the last returned name. |
| dockerhub | Use registry-1.docker.io as host, hub.docker.com as catalog_host and namespace names as repositories. | Short-lived bearer token for the Hub namespace API. The reader regenerates numbered pages and checks the count. |
| gar | Use LOCATION-docker.pkg.dev as host, artifactregistry.googleapis.com as catalog_host and project/repository pairs as repositories. | Short-lived Google OAuth bearer token for dockerImages.list. Every returned URI must match the approved authority and repository and include a digest. |
| ecr | Use ACCOUNT.dkr.ecr.REGION.amazonaws.com as host and api.ecr.REGION.amazonaws.com as catalog_host. This path supports the standard commercial partition. | Temporary credentials for the read-only DescribeRepositories operation. Use the special format below. |
| acr | Use the exact Azure public cloud login server ending in .azurecr.io, including any generated DNS suffix. Omit catalog_host and catalog_project. | A separate short-lived ACR data-plane bearer token for read-only repository listing. The metadata reader uses the same login server with its own credential. |

Nexus, Artifactory, ECR, ACR and Distribution readers filter to the exact names or subtrees in `repositories`. Enable listing only when enumeration across the whole backing project or registry is permitted. A dedicated ECR catalog file contains `host` (the API host), `registry` (the exact registry authority), `catalog_api` set to `ecr`, `access_key_id`, `secret_access_key`, `session_token` and `expires` (UTC RFC 3339, no more than 12 hours ahead). The temporary identity must be limited to approved listing. No ECR API key is sent to the registry. Use a separate staged Docker read credential there. Renew credentials with an authorized identity agent by atomic file replacement before each expires. These readers do not mint credentials or extend grants.

Each scan still requires the separate image approval and transfer grant. Only successfully enumerated names can receive follow-up tag or manifest requests. Catalog errors discard the listing. A throttled signed ECR POST ends this poll without replay. Run `go test -race ./pkg/registry` to exercise controlled transport responses, credential boundaries, malformed pages and revocation. These tests do not establish vendor interoperability.

### Azure Container Registry

Choose **Azure Container Registry** under **Discovery scope** for a reader
authorized to enumerate the whole catalog. Enter the registry login host,
without a scheme or port, and one approved repository path or prefix per
line. For example, `team/app` also includes `team/app/api` but excludes
`team/application`. Filtering occurs after listing. With repository-only
permissions choose **Exact repositories** instead. Existing Distribution
catalog policies continue to work unchanged.

For a reader named `east`, the administrator stages the manifest credential
in `east.json` and the separate listing credential in `east-list.json`.
The latter contains only `host` matching the login server, `catalog_api`
set to `acr` and `token`. Obtain a short-lived registry access token through
approved identity tooling. An Azure management token, refresh token or client
secret is unsuitable. Restrict the listing identity to catalog read access
and rotate the files as described above. Keep credentials out of the console.

The reader uses `GET /acr/v1/_catalog` with API version `2021-07-01`, the
configured page size in `n` and the last validated name in `last` for later
pages. A full page or Link header triggers another request to that same path.
The reader ignores returned URLs. An invalid, duplicate or out-of-order
entry, an authorization error on a later page, or more than 32 pages or 256
names including filtered entries discards the whole listing. Split large
registries into explicit repository lists to avoid broad catalog access.

Check the downloaded connection for `catalog: true`, `catalog_api: acr` and
separate file references. After administration, run the normal sync and
inspect the retained names and platform digests. Validate against an
authorized Azure test registry before relying on these results. The
controlled tests cover protocol behavior without contacting Azure.

## Select and review

In the rootless evaluation, sign in as analyst and open **Integrations → Image registries**. Use the local tenant's saved captures where available or open an approved latest JSON export from the reader. Standalone quickstart does not mount registry secrets. Offline files are unverified, session-only and limited to 4 MiB. Select a registry, filter repositories, select individual rows or all matching pages, then open a name to inspect tags and choose digests. Selection persists through back navigation. Aliases count once per manifest. A change of registry resets selection. Registry discovery alone supplies no vulnerability information.

Under **Save or restore a selection**, download a private selection file before closing the browser. Between approved batches, **Save remaining selection** omits queued digests. Files hold up to 4,096 references and expose names, tags and digests. They carry no credentials or authorization. In a fresh analyst session refresh the registry, select the same connection and restore the JSON. A changed tag, platform, parent index, digest, repository, expired capture or missing reference stops restoration. Check queue history before proceeding. The current worker and server must independently accept each request.

Open **Create an assessment profile**. Select any nonempty subset of Krino, Trivy, Grype and Clair. Pin up to 32 exact manifests if needed. Application assignments require an exact application name. For association choose exactly one scope. Organization matches the tenant ID (local in evaluation), registry matches the connection ID, repository matches ID/repository. A mismatch fails without a broader fallback. Cluster, namespace and application remain planning preferences for registry associations. A label cannot grant access. Save a new ID to revise a profile. Up to 64 immutable profiles per tenant.

Choose **Import saved reports**, select saved results or combine individual documents, then choose the expected reports before submitting. The default expects all four. Missing selected reports remain gaps, unexpected reports are rejected and omitted engines do not count against coverage. Source files alone cannot establish independent closure. Review state, profile, missing coverage and downloads under **My assessments**.

## Follow a finding

1. Start with `./quickstart.sh` and an analyst session. Under **Integrations → Image registries**, choose a synced registry or load a reader export. Search and sort the list. A repository can have several tags pointing to the same platform manifest.
2. Open the repository and select **Inspect** next to the tag. Compare the full SHA-256 digest and platform against your trusted source. An image index alone cannot match a report. Conflicting platforms are excluded. A missing report platform is marked unverified.
3. If no capture matches, **Import reports for this digest** opens the existing combine form. Check the prefilled manifest, application, capture time and authorized inputs. Submit the import and wait for it under **My assessments**. Return to Integrations and refresh assessments. Refreshing replays saved evidence without contacting any registry or starting scanners.
4. In the authorized registry, open **Unbound reports for separate review**. A tenant analyst can use **Associate this report** for a single-image import under a matching saved profile. Check the exact tag, platform, capture, report snapshot and profile. State the basis of the review without including secrets and choose **Confirm association**. An offline catalog cannot authorize this action. Reports with no profile, multiple assets or mismatched scope remain separate. Multiple repositories or tag aliases require their own explicit confirmations. Selecting rows alone starts no work.
5. Select an application at the desired capture time. Expand **Coverage and original evidence** to check individual runs, sources and feed labels. An example marker comes from a declared synthetic feed or lineage. Its absence establishes no trust. Counts use the newest saved vulnerability capture per application and manifest, preferring non-example reports over marked examples. An earlier capture remains accessible. A partial capture never borrows reports from an earlier scope.
6. Search by component or advisory, open a version and select a finding. Review reported impact and prerequisites, individual observations, disagreement, proposed correction and verification. Unknown dependencies and missing runtime context require follow-up. A reported KEV listing is historical evidence. Verify it against fresh intelligence.
7. **Review task** opens the exact job and finding in another tab. Use the existing role-controlled decision process, then **Refresh decision** in the original tab. The breadcrumbs retain filters and selections in this page. Export JSON or open the full assessment for its other outputs. A decision is neither a live patch nor independent closure.

Reported CVEs count distinct canonical CVE identifiers across the visible scope. Finding instances include non-CVE advisories and disputed observations grouped by the assessment. A dash means no established count. Inventory alone, missing evidence and incomplete coverage must never be interpreted as a clean result. The analyst summary uses the local tenant's bounded history. If evidence fails replay or exceeds the summary limit, open individual assessments in History and investigate before relying on the list.

### Repeatable evaluation

Use an isolated installation with two approved disposable HTTPS connections. Configure the reader against the same local tenant manager that serves the console, or run the authorized operator integration harness in a private lab. The stock quickstart has no registry credentials or sample server authority. A local exported JSON file exercises the unbound path only. Do not expose PostgreSQL or mount a container socket.

- Select one row and then all matching pages. Check the selected rows and unique manifest count before saving preferences. Over 32 unique manifests, narrow the selection or create separately reviewed profiles. No implicit batches. A pinned profile must receive the full selected set. Use one manifest per profile for linkable imports.
- Import an authorized, single-image `krino.results/v1` with the correct immutable manifest and a saved profile. Complete the association above. Refresh, reopen the linked report and follow its task. Compare with the same digest in a second registry. Only the explicitly reviewed occurrence contributes.
- Move the tag in the disposable registry to another approved image and run the next due sync. Inspect the historical link and check the new digest is unassessed. Remove that repository from the allowed scope, sync and confirm the previous linked download returns 403. A new authorization requires a new review.
- Submit a separate partial import under the same profile, omitting a selected report. Confirm missing coverage. No assessment or campaign is automatically overwritten, executed or closed.

The local API uses GET and POST `/local/image-history` for replay and association. Linked reports use `/local/linked/{link}/{job}/{file}` and the existing decision procedure. A linked task URL can be reopened with a valid analyst session. The original tenant report remains independently reviewable. See [retention and revocation](platform-storage.md#registry-review-migration).

## Schedule external results

Control the same profiles on the platform with this example private JSON.

```json
{"id":"payments","scanners":["trivy","grype"],"mode":"adaptive","scope":"application","target":"Payments","cpu":500,"memory":256,"slots":2,"timeout":180,"engine_seconds":30}
```

```sh
bin/krino-platform profile-save --config "$MANAGER" --input "$PRIVATE/payments.json"
bin/krino-platform profile-list --config "$READER"
bin/krino-platform profile-poll --config "$MANAGER" --profile payments --interval 900 --input "$PRIVATE/results.json"
bin/krino-platform worker --config "$WORKER" --cpu 750 --memory 384 --once
bin/krino-platform history --config "$READER"
```

Run profile-poll on a timer against an atomically replaced [results file](unified-reporting.md#select-expected-scanners). Use one ordered export stream per profile. Each newer capture can queue once after the persisted interval (60–86400 seconds). A future, regressing or more than 24-hour-old capture is rejected. A UUID identifies the job. `not_due` and `unchanged` submit nothing. Failed or cancelled processing needs manual review and retry. The capture clock cannot authenticate scanner intelligence. Use the existing [signed renewal](platform-storage.md#scheduled-signed-evidence) and fleet review for supported approved updates. New tags or updated intelligence require fresh authorized evidence. Profile polling never invokes a live scanner.

## Limits and recovery

- Discovery permits 1–50 requests/s per connection, 1–100 items/page, 32 pages per list, 256 list entries, 256 requests total, 1 MiB per response, 16 index children, 10 seconds per request and 90 seconds per capture. PostgreSQL bounds each stored JSON capture to 256 KiB. Split larger scopes. Budget aggregate traffic across connections and tenants.
- Profile processing reserves 250–750 mCPU and 128–384 MiB. Each parser reserves 125 mCPU and 64 MiB. Sequential uses one slot, concurrent uses up to 1–4 and Linux adaptive execution uses the existing batch sampler within those limits. Other systems fall back to serial adaptive processing. One asset at a time per worker, one login per concurrent worker. Enforce hard CPU, memory, scratch and database quotas externally. No disk extraction or historical cache reuse for these imports.
- Job deadlines span 5–600 seconds including queue time. Each decoder has a cooperative timeout of 1 second up to the job limit. The existing 30-second lease can expire sooner. The worker fences cancelled, expired and stale publications. Active identical submissions coalesce. Header and original input together must fit 4 MiB. A new capture does not invalidate historical evidence.
- Use [cancel, reap and restore procedures](platform-storage.md). Queued, running, partial, complete, cancelled, failed and timed-out states describe processing only. Outdated input and blocked registry access are intake/discovery conditions. No separate pending, outdated or blocked queue states yet.
- Run `go test -race ./pkg/registry ./pkg/report ./internal/platform`, `scripts/test_platform.sh` and `scripts/test_evaluation.sh` on isolated test hosts. The last command uses a disposable rootless Podman evaluation and resets it. See [evaluation](evaluation.md) for prerequisites. Run independent registry tests with scoped read-only credentials, denied paths, rotation, multiple pages, moved tags and invalid TLS before claiming support.

### Workload-specific priorities

See [Contextual vulnerability review](contextual-review.md) for the signed pod inventory, reviewer authorization, read-only offline provisioning, expiry and invalidation procedure. The linked view and JSON derive deployment-specific urgency. Summary counts, other repositories and the tenant ledger retain the source report scope.


### Select approved images

For an indexed tag, review each architecture separately. An approval can require a specific parent index as well as the immutable child. A moved tag or substituted parent requires a new matching capture. See [worker and relay limits](approved-images.md#larger-images-and-blob-storage) for storage-backed registries. Successful discovery alone does not authorize retrieval.

After a connected read, use **Scan image** or select repositories and tags and choose **Scan selected images**. Review every alias and the matching application, digest and platform. Each manifest requires either a local archive or a separate [private transfer grant](approved-images.md#transfer-an-authorized-package-image) for its exact repository and platform. An imported catalog or permission to list tags cannot authorize acquisition. A changed capture requires a fresh selection. A registry request retains the exact selected rows for association. **Refresh approved images** switches to local-only selection.

Check that the same digest under another registry or unselected alias has no automatic association. Follow the selected row through **Inspect**, the worker mapping and component to the advisory and remediation task. The source download is a normalized worker snapshot. The mapping is unsigned. Optional encrypted originals stay on the processor. Signed coverage and independent closure remain open.

## Select changed images

After two scheduled polls, open **Integrations**, refresh assessments and
choose the registry. Expand **Changes since the previous sync**. This compares
the last two stored observations for that connection. It does not contact the
registry. Expand a row to see the previous and current platform digests and
optional parent indexes. A newly visible alias may refer to existing content.
Rows no longer observed can reflect scope or permission changes. Their absence
establishes neither removal nor remediation.

For up to 32 changed rows, **Select these rows instead** replaces the current
selection and opens the review. For larger sets, narrow the selection in the
repository list. Choose **Scan selected images** to check eligibility, scanners
and schedule before submitting. The normal worker still requires explicit
acquisition authorization for every selected image.

The analyst-only local API `GET /local/registry-pair/{id}` returns the two
latest tenant records in descending sequence order. A failure between successful
polls, a stale current inventory or a conflicting platform identity prevents
selection through comparison. Refresh after the next complete sync. An imported
catalog has no authenticated history and cannot use this shortcut.
