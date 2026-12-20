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

Confirm a disposable member can access only its assigned scope. Check that a removed group, expired observation or changed realm denies access. Group removal can take effect only after outstanding tokens expire or the server's local authorization changes. For immediate revocation, stop the affected listener, remove compromised keys and the member's mapping or apply the [certificate revocation procedure](assessment-console.md#enterprise-certificate-binding-and-rotation), preflight and restart. Do not relax required federation to recover service. Keep tokens, private configuration and identifiers out of reports.

Run the Linux regression tests against generated test certificates and local services.

```sh
go test -race -count=1 ./internal/console -run 'TestDirectory|TestTokenScope|TestFederatedTLS|TestBroker'
```

These tests exercise signed claims, mTLS, device flow and rejection paths. Interoperability with a customer directory, broker, deprovisioning workflow and hardware identity controls remains part of independent identity qualification. This profile adds no native LDAP bind, directory synchronization, browser SSO or dynamic role provisioning.
