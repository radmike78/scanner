# Require a current directory group for managed clients

A private console administrator can require a fresh, issuer-signed group membership for every federated subject. Use this when your existing identity broker can check LDAP or Active Directory during sign-in. Krino verifies a restricted access token offline. The broker owns directory access, identity matching and group queries. No directory passwords or queries go through Krino.

This option narrows access. A group alone cannot create an account, change a tenant, elevate a viewer, authorize a repair or replace a client certificate. The standalone demo still uses its existing login.

## Configure a private evaluation

1. Follow the [managed client enrollment instructions](assessment-console.md#managed-client-federation). Approve the issuer, pinned keys, TLS client, exact subject, tenant and local role separately. Enable `require_federation` for every tenant that must require tokens from all members. Explicit certificate-only members in other tenants retain their existing access. Never assign one person a fallback certificate-only account in the protected scope.
2. Have the identity administrator bind the subject to one stable directory identity. Use a directory-controlled group identifier such as a canonical object GUID. Establish the nested-group policy at the broker. Require a fresh lookup over an authenticated channel, active account and current required membership. Fail closed on directory errors or incomplete responses. Do not use display names, editable attributes, group filters from the client or forwarded headers.
3. Add `directory` inside the existing `federation` object. Configure one required group for each exact federated subject across this server. Use only synthetic IDs in shared examples.

```json
{
  "directory": {
    "realm": "evaluation-forest",
    "max_age_seconds": 120,
    "required_groups": {
      "reader-328": "1dbf95e7-7294-4ba6-a4bb-99cda7d81666",
      "reviewer-515": "3535dc97-e3ce-499d-9111-63aab11763d0"
    }
  }
}
```

Realm and group IDs are case-sensitive. Use 1–128 ASCII characters, starting with a letter or digit, followed by letters, digits, periods, underscores or hyphens. Missing, extra, duplicate or empty subject mappings fail validation. Use an integer maximum age from 1 through 300 seconds. Existing limits on configuration and token sizes apply. Omit the option on deployments that do not use this profile.

4. Configure the approved broker to issue exactly one signed `directory` claim inside the **access token**. Example for the reader above, with illustrative Unix timestamps only.

```json
{
  "directory": {
    "realm": "evaluation-forest",
    "group_id": "1dbf95e7-7294-4ba6-a4bb-99cda7d81666",
    "checked_at": 1800000000,
    "valid_until": 1800000120
  }
}
```

The lookup time must be positive and no later than issuance. Set token expiration at or before both the membership deadline and lookup time plus maximum age. Reject outdated observations at the broker. Never restamp cached membership to extend access. The console enforces the same constraints per request, including reuse of a TLS connection. Unknown fields, a missing claim or an unexpected claim without a configured directory policy fail authorization. All existing subject, issuer, certificate, audience, scope, role and optional SAML checks remain in force.

5. For a [device read](assessment-console.md#interactive-device-sign-in-on-a-managed-workstation), supply the matching policy on the workstation with **only that workstation user's subject** in the group map. Do not distribute other users' IDs. Leave the OIDC ID token profile unchanged. If SAML context is required, the matching signed context must still appear in both tokens.

## Verify and revoke

Back up the protected configuration and stop the private service before preflight. Use its existing state, checkpoint and protected file permissions. Use the ordinary service start procedure after preflight passes.

```sh
bin/krino console-state --config "$CONFIG" preflight
```

Confirm a disposable member can access only its assigned scope. Check that a removed group, expired observation or changed realm denies access. Without ongoing synchronization, group removal takes effect when outstanding tokens expire or the server’s local authorization changes. For immediate revocation, stop the affected listener, remove compromised keys and the member's mapping or apply the [certificate revocation procedure](assessment-console.md#enterprise-certificate-binding-and-rotation), preflight and restart. Do not relax required federation to recover service. Keep tokens, private configuration and identifiers out of reports.

## Suspend a directory member or require fresh authentication

For local enforcement before a token expires, optionally add this member to the server's `federation.directory` configuration. Keep the file and its path off user workstations. The server enforces its own policy even if the workstation omits this setting.

```json
{
  "revocations": {
    "path": "/etc/krino/private/directory-status.json",
    "sha256": "<64 lowercase hex digits from the approved file>"
  }
}
```

Create the file with the configured realm and exactly one entry for each subject in `required_groups`. Replace the example timestamp with the approved Unix second. The limit is 256 KiB.

```json
{
  "schema": "krino.directory-revocations/v1",
  "realm": "evaluation-forest",
  "subjects": {
    "reader-328": {"state":"active","checked_after":1799999900},
    "reviewer-515": {"state":"suspended"}
  }
}
```

- **Active** requires a signed directory check strictly later than the positive cutoff. Where SAML is required, its authentication time must also be later. Refreshing an access token with old evidence fails.
- **Suspended** denies every new request from this subject. All other group, certificate, token, tenant and local role requirements continue to apply.

Use an administrator-controlled local directory on every replica. Give the service account read access to the private regular file and no write access to its parent directory. With `POLICY` set to the configured absolute path, `REVIEWED` to the approved document, `APPROVED_SHA256` to its separately recorded digest and `SERVICE_USER` to the console account, install atomically as the administrator.

```sh
set -eu
umask 077
next=$(mktemp "${POLICY}.XXXXXX")
install -m 0400 -o "$SERVICE_USER" -- "$REVIEWED" "$next"
printf '%s  %s\n' "$APPROVED_SHA256" "$next" | sha256sum -c -
mv -T -- "$next" "$POLICY"
```

At startup the pin must match every byte, including whitespace. During service, administrators may replace the file to raise cutoffs or suspend subjects. The verifier checks on each authorization, including reused TLS connections and reauthorization before a ledger commit. A missing, unsafe, malformed, incomplete or less restrictive file denies all directory access until a valid file restores at least the last observed restrictions. This mechanism does not cancel work already authorized or synchronize replicas. Verify denial with a previously valid token on every replica.

Record each change outside the service and update the protected startup pin before restarting. Never restore an older file and pin together. To restore a suspended member, stop the listener, authorize a new cutoff after incident response, revoke compromised credentials and follow the [floor recovery procedure](#protect-revisions-across-restarts) before preflight and restart. Check that old tokens fail and that a fresh sign-in permits only the intended role.

## Regression checks

Run the Linux regression tests against generated test certificates and local services.

```sh
go test -race -count=1 ./internal/console -run 'TestDirectory|TestTokenScope|TestFederatedTLS|TestBroker'
```

These tests exercise signed claims, mTLS, device flow and rejection paths. Interoperability with a customer directory, broker, deprovisioning workflow and hardware identity controls remains part of independent identity qualification. The broker retains LDAP bind and group management. Krino grants no new role at sign-in.

## Synchronize broker removals

A directory administrator can publish a signed projection of active members to the private status file. Add this field inside `revocations`, alongside the existing absolute `path` and startup `sha256` pin.

```json
"signed_sync": {
  "catalog": "evaluation-reviewers",
  "ed25519": "<unpadded base64url of the separate 32-byte sync public key>"
}
```

Use a different key from every access-token signer. Assign each policy its own stable catalog, even for the same realm. Export the full projection from the authoritative broker. Use integer Unix seconds and a strictly increasing revision. The following single-subject projection illustrates the format.

```json
{
  "schema":"krino.directory-sync/v1",
  "realm":"evaluation-forest",
  "catalog":"evaluation-reviewers",
  "revision":48,
  "issued_at":1800000000,
  "expires_at":1800000120,
  "active":{"reader-328":{"group_id":"1dbf95e7-7294-4ba6-a4bb-99cda7d81666","checked_after":1799999900}}
}
```

Sign the exact UTF-8 JSON bytes with Ed25519. Write a JSON object containing `payload` and `signature` as unpadded base64url strings. Use the atomic installation procedure above. The outer object must fit 256 KiB. Pin the exact outer file at startup. Publish a replacement before expiry, with validity at most `max_age_seconds`. The console checks each authorization, including reuse of an existing connection. A bad signature, time reversal, changed audience catalog, stale file, unauthorized subject or revision rollback denies directory access. The console consumes local files without making directory or internet calls.

**Missing members or group mismatches suspend access.** The example excludes reviewer-515 and would suspend that account. Cutoffs can only increase. File-backed listeners retain suspensions across restarts. See [floor recovery](#protect-revisions-across-restarts) for reinstatement. Keep monotonic revision and restart pin custody outside the listener. Refresh all replicas separately. Revoke sessions at the issuer as well. The broker still owns LDAP or AD lookup and IdP session management.

## Poll a managed broker

A connected managed listener can automatically fetch the signed projection above. Keep the [local emergency file](#suspend-a-directory-member-or-require-fresh-authentication) in its plain `directory-revocations/v1` format with the administrator's startup digest. This option needs that file. Choose either local signed file delivery or remote polling for the signed sync. The local emergency file always takes precedence over remote access. Leave polling absent for disconnected use.

With approval for the broker connection, add this top-level member to the managed service configuration. Use a private path under the exact HTTPS `federation.issuer`, an issuer CA bundle, and a dedicated client-auth certificate and key. Follow the same private file ownership and mode requirements as enrollment. Do not enroll the reader as a person or reuse the listener's key.

```json
"directory_poll": {
  "endpoint": "https://id.example.org/krino/membership",
  "issuer_ca": "/etc/krino/private/broker-ca.pem",
  "certificate": "/etc/krino/private/reader.pem",
  "key": "/etc/krino/private/reader-key.pem",
  "interval_seconds": 15,
  "minimum_revision": 48,
  "signed_sync": {
    "catalog": "evaluation-reviewers",
    "ed25519": "<separate base64url sync public key>"
  }
}
```

1. Require mutual TLS 1.3 at the broker. Restrict egress to the approved issuer and authorize that reader only for this catalog. Serve the signed envelope over GET as HTTP 200 with `application/json`, uncompressed, at most 256 KiB. The listener sends no access token, browser cookies or subject list. It rejects redirects and times out after four seconds. The refresh period must be 5–60 seconds and at most half the configured membership age.
2. Before every restart, reconcile current suspensions and cutoffs into the local emergency file, pin its digest and update the minimum revision from the broker's protected revision log. The file-backed listener also checks its persisted revision floor. Stateless backend and current-source listeners still rely on the external log at restart. Run the preflight above. Only the live managed listener contacts the broker.
3. Start the listener. When `log_events` is enabled look for `directory_verified` or `directory_unavailable`. Check **Settings → Directory check valid until** after signing in as a disposable federated user. This shows the projection deadline at page load. Each request checks membership again. A missing initial result, failed refresh, bad signature, replayed earlier revision or expired projection denies federated access. A successful result lasts at most two refresh intervals, bounded by its expiry and the client certificate expiry.
4. Remove the test member from a new signed revision and confirm the next successful refresh denies the existing session. Reinstatement requires a separately approved restart. The poll cannot assign roles, add users or manage the upstream identity-provider session. Existing certificate-only members remain separate.

Run `go test -race ./internal/console -run TestDirectoryPoll` for the controlled broker test. Check the real identity provider’s signing, tenant isolation, member lifecycle and outage behavior separately.

## Delegate one pending exception

An administrator may enroll an additional certificate-bound member with role `delegate` for one pending exception. Only use this for a person already cleared to read the tenant assessment and its review history. Keep the direct sponsor enrolled as an approver in the same tenant. The sponsor and delegate must both be distinct from the owner and requester. Retain the sponsor's written authorization separately. The server verifies local policy, not the human sponsor's signature.

1. Stop the private listener. Export and protect a current ledger checkpoint using the [console procedure](assessment-console.md). Configure the matching tenant checkpoint. Obtain the exact assessment digest and pending subject from its review history.
2. Supply a separate member ID and key and all mandatory URI, federation and directory mappings. Set the role to `delegate` and supply the following member field. Use the checkpoint event count as the revision and a UTC interval of seven days or less.

```json
"exception_delegation": {
  "sponsor":"review-lead",
  "digest":"<assessment digest>",
  "subject":"<pending exception subject>",
  "revision":12,
  "start":"2027-03-01T12:00:00Z",
  "end":"2027-03-01T14:00:00Z"
}
```

3. Run preflight and restart. Open **Review exception** as the delegate. Only grant through the requested date or decline is possible. A newer ledger revision consumes the mandate, including when an unrelated task changes. The server checks the time window during authorization and immediately before persistence. This role cannot assign work, authorize testing, confirm closure, retrieve original scanner payloads or change a deployment.
4. Open **Settings → Search decision history**. Search by actor, sponsor, owner, application, advisory, subject digest or reason. The projection uses the current assessment only. It includes the actual actor and `delegated_by` sponsor for delegated decisions. Key hashes stay out of browser history exports. Settings also shows the current member's credential rotation state. Update the external checkpoint after the decision and remove temporary enrollment after the exercise. Do not restore older checkpoints and policies.

For an offline Chromium UI regression with synthetic session data, build the CLI and run `python3 -B scripts/identity_browser.py`. The separate Go tests exercise actual authorization and persisted decisions.

## Browser sign-in

Use this optional interactive flow on the managed TLS console. The local
evaluation access key remains separate. A browser needs an enrolled mTLS
client certificate and a federated subject with an assigned human role.
The feature is off by default. Omit it in disconnected installations.

1. Configure [managed client federation](assessment-console.md#managed-client-federation)
   and enroll the user. Require federation on the tenant if every member
   must use it. Keep monitor accounts on the existing machine interface.
2. Register a public authorization-code client at that issuer. For a listener
   on port 4443 the **only** redirect URI is
   `https://127.0.0.1:4443/oidc/return`. Require PKCE S256, `openid krino`,
   and a direct `form_post` response from the issuer origin containing
   only `code` and `state`. The browser must send its Origin. Prevent any
   intermediary from recording requests, tokens or form bodies.
3. Require the broker to authenticate the same enrolled client certificate
   on its authorization page and bind the returned access token to the
   certificate's DER SHA-256. The console does **not** possess the user's
   private key. A provider requiring the browser's key at the token
   endpoint is incompatible. Use the existing Krino signed access and ID
   token profiles including subject, nonce and any SAML and directory
   controls. Return JSON with `id_token`, `access_token`, `token_type` set
   to `Bearer`, `expires_in` from 1 through 300 seconds and optional
   `scope` set to `krino`. Refresh tokens and extra fields are rejected.
4. Add the following top-level member to the private console configuration.
   Use different HTTPS URLs below the exact issuer, a dedicated issuer
   hostname, a private PEM trust file readable only by the service and
   TLS 1.3. The token exchange rejects redirects and ignores proxy settings.

```json
{
  "browser_login": {
    "authorization_endpoint": "https://identity.example.test/authorize",
    "token_endpoint": "https://identity.example.test/token",
    "issuer_ca": "/srv/krino/config/issuer.pem"
  }
}
```

5. Run `bin/krino console-state --config "$CONFIG" preflight`, restart
   `bin/krino console --config "$CONFIG"` and use a dedicated browser
   profile on the managed workstation. Open
   `https://127.0.0.1:4443/sign-in`, sign in and choose **Continue to Krino**.
   The cross-site form callback cannot issue a session. The final
   same-origin confirmation needs the original Strict, Secure, HttpOnly
   challenge cookie and the same client certificate.
   The two-minute challenge is single-use. No issuer token enters the
   dashboard. Only one active session per enrolled certificate is retained
   in server memory. Starting a new login replaces the pending challenge,
   and a successful login replaces the previous session.
6. Check **Settings → Session expires** and **Sign out of Krino**.
   The client certificate and live authorization policy are checked on
   every request. The session ends at the earliest certificate, issuer or
   local expiry, on local sign-out or listener restart. Issuer logout is
   separate. Close all tabs after use. Signing out cannot recall reports
   already displayed or downloaded. Reject any issuer that cannot prevent
   untrusted applications on its origin from submitting callbacks.

For controlled development tests run
`go test -race ./internal/console -run TestBrowserLogin` and the Chromium
check above. The former uses local TLS servers with test keys, the latter a
synthetic dashboard. Neither validates a particular enterprise IdP.


## Protect revisions across restarts

The private file-backed listener automatically records local restrictions and signed broker revisions in `directory-floor.json` under the locked state directory. It writes the file at startup when directory revocations are configured and durably replaces it before accepting a changed projection. A failed write blocks directory access. Check disk space, permissions and the last accepted restrictions before recovery. Preflight reads without writing. After initial setup, add `"require_directory_floor": true` at the top level of the server configuration to refuse startup if the file is missing. This option requires a file-backed listener and a directory revocation policy.

A restart with the same signed revision requires the same envelope bytes. A newer revision cannot lower a cutoff or reverse a suspension. A remote floor cannot sign anyone in before a successful poll. Retain the local emergency file, startup digest and broker minimum. A lower local plain cutoff, conflicting revision, changed policy binding or corrupt floor prevents startup or denies the refresh.

Keep the floor private and independently back it up with current restrictions, signed revisions, pins and access histories. Review archives do not include these files. The checksum detects corruption. An attacker who can rewrite trusted local state or restore an older copy can defeat local history checks. Maintain external custody on each replica. Stateless database and current-source listeners retain process-lifetime protection only.

For authorized reinstatement or a policy migration, stop the listener, preserve the previous floor under separate custody and reconcile **all** suspensions and cutoffs with each source. Require a new cutoff for each reinstated identity and a newer signed revision. Carry forward every other restriction in the pinned local policy and broker minimum. With separate operator approval, archive the old floor outside state, remove the required-floor setting for one supervised initialization, preflight, start, verify the new floor and reinstate the setting. Never clear the floor to resolve a failed refresh.

## Review managed account access

On a private file-backed listener, prepare two independently controlled, federated **viewer** members as access administrators. They retain viewer access to the tenant assessment. Pre-enroll each candidate with the ordinary certificate, unique ID and federated subject. Give a new candidate the role `inactive` to refuse all sign-ins. Include administrators and candidates in the required group map and revocation policy. Verify these bindings and directory membership separately. Adding subjects to an existing floor requires the policy migration above.

Add this optional object inside the tenant. Only the listed candidates can change between `inactive`, `viewer` and `analyst`. Both administrator IDs must be separate from all candidates. The directory revocation policy is required.

```json
{
  "access_review": {
    "requester": "account-operator",
    "reviewer": "account-reviewer",
    "accounts": ["new-reader"]
  }
}
```

1. Sign in to the managed listener as the requester and open `/access` on the same origin. Select the candidate and desired role. Review the current role and confirm the request.
2. Use the separate reviewer sign-in at `/access` to check the identity, entitlement and request history. Approve within 24 hours or decline. A stale page, changed account or changed role cannot authorize a decision. Refresh after a conflict. Only one change can be pending per tenant.
3. Approval stages the change. Record the displayed digest independently. Stop the listener and compare the approved digest with SHA-256 of the exact private `access-<tenant>.json` file in state. Review the history and current entitlement again. Place the digest in `approved_sha256` inside `access_review`, leaving the original member roles unchanged. Run preflight and restart. Confirm the role in **Current access** and test the candidate's effective privileges. Use emergency suspension for immediate denial.
4. Retain the latest activation pin outside writable state. Protect against joint rollback of history and configuration. History binds to the enrolled member list, issuer and directory group map. Plan a separate, reviewed migration for changes to those bindings or before the 256-event limit. Keep the original history and migrate the approved effective roles and restrictions explicitly.

Authenticated administrators can also POST JSON to `/access` with the exact origin, `Content-Type: application/json` and `X-Krino-Intent: access`. Supply `account`, `role`, `action` (request, approve or decline) and the page's `data-head` as `head`. Success returns 204. Refused identity or intent returns 403, stale or invalid transitions return 409 and storage failures return 503. Reload before retrying. The page never accepts certificates, directory subjects, tenant names or administrative role grants. Automatic directory account creation, external identity changes and real provider qualification remain outside this workflow.
