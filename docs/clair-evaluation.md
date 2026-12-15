# Clair and Quay in the Linux evaluation

Krino can start an isolated Clair 4.9.0 service, check existing Clair APIs
and Red Hat Quay registries, and show the latest check under **Integrations**.
You can use either mode or both. All checks are read-only. No image is submitted
to a registry, indexer or matcher. A healthy Quay registry does not establish
that its security scanner is enabled.

## Parallel image comparison

Run `./quickstart.sh compare` for terminal results or add
`--output "$HOME/krino-lab.json"` to save a private snapshot in a trusted
directory. Use a fresh path each time. The dashboard and persistent Clair
service can be stopped during this test.

- Use a clean Linux amd64 checkout, rootless Podman 4.9+ with delegated cgroup
  v2 limits, two CPUs, 6 GiB RAM, 5 GiB free Podman storage, temporary storage,
  Git, tar, curl and Python 3.10+. The build needs HTTPS for pinned images,
  verified Go modules and SHA-256 checked Trivy and Grype releases.
- The launcher creates a separate Clair and PostgreSQL pair with no published
  ports. The test worker has no external network, registry access, database
  socket or host mounts. The disposable matcher starts empty. The launcher seeds
  one synthetic Python advisory through clairctl. The Python-only images
  contain no RHEL content. Only this disposable lab supplies explicitly empty
  RHEL mappings for offline indexing. No index or match results are seeded.
- For each immutable OCI archive, Trivy and Grype read the archive, Clair
  indexes its verified layer over private loopback and Krino matches the
  corresponding inventory. Each engine uses the same fictional advisory
  KRINO-LAB-0001. They share a source, so agreement cannot measure accuracy.
- Expect one observation per engine for 1.0.0 and zero for 1.0.1, with
  positive four-way overlap on both. Native matching starts on dispatch of
  the Clair index request. The test intersects the native match call with
  the common interval
  of the two scanner process lifetimes and Clair's index-to-match request
  sequence. This measures elapsed overlap only. Missing coverage, a result
  mismatch or no overlap fails the command before snapshot export. The
  comparison groups equivalent 1.0.1 fix boundaries for this single test
  rule and retains the scanner wording on normalized proposals.
- After a successful run, sign in as the evaluation analyst. Under
  **Integrations → Compare Trivy, Grype and Clair**, select **Import comparison
  snapshot**, choose the file, confirm authorization and start the import.
  The snapshot contains observations and evidence hashes. The temporary
  services, database and worker are removed on normal exit. Build caches
  and downloaded base images can remain.

This isolated test accepts no workload arguments. It cannot connect to a
production matcher, use live feeds or validate registry access. The following
service commands are separate from the comparison.

## Local service

Use a current clean checkout with Linux rootless Podman 4.9+, cgroup v2,
two CPUs, at least 4 GiB RAM and 2 GiB additional free Podman storage.
The first service start needs access to the pinned Project Quay and Docker
Hub images. See the [image review](third-party-integration-policy.md#optional-offline-clair-service--2026-12-14).
Run as your regular user.

```sh
./quickstart.sh
./quickstart.sh clair start
./quickstart.sh clair status
```

Sign in at [localhost](http://localhost:8080), open **Integrations → Clair
and Red Hat Quay** and select **Reload last check**. Run the status command
again to take another measurement. Reloading does not initiate a connection.

Clair uses a dedicated PostgreSQL 17 cluster and an isolated loopback
namespace. No published ports, host bind mounts, container runtime sockets,
external registry access or shared Krino database. Local readiness checks
PostgreSQL, both diagnostic endpoints and the authenticated indexer state.
A newly generated signing key stays within the local evaluation boundary.
The launcher uses it in memory for a 20-second local request. No remote
instance receives this key. The isolated service starts without advisory
data and cannot fetch updates or images. It cannot report a clean image.

The service lifecycle is separate. Stopping or resetting the dashboard
does not delete or stop Clair. A web restart clears the last check.
Run these only when you want to stop the pair or discard its local data.

```sh
./quickstart.sh clair stop
./quickstart.sh clair uninstall --yes
```

## External instances

Ask your administrator for the exact **authorized HTTPS origin** of each
service, the CA certificate if needed, and a short-lived, read-only bearer
token if required. For a Clair API protected by a shared signing key, obtain
a scoped JWT through the administrator. Never provide the signing key.
Restrict access at the gateway to the listed paths. Avoid exposing a
diagnostic listener directly. No registry pull or database login is needed.

Store a JSON array outside the checkout in a private directory. Use
absolute paths. Each profile needs a unique lowercase alias, up to 32
letters, digits or hyphens, starting with a letter. Reserve `local`.
Use only non-sensitive aliases because signed-in reviewers can see them.

```json
[
  {"name":"east","kind":"clair","origin":"https://clair.example.invalid","token_file":"/home/alex/.config/krino/east.jwt"},
  {"name":"west","kind":"clair-health","origin":"https://diagnostics.example.invalid","ca":"/home/alex/.config/krino/lab-ca.pem"},
  {"name":"registry","kind":"quay","origin":"https://quay.example.invalid"}
]
```

Replace the example origins and paths. The configuration and token files
must be regular, single-link files owned by the current user, mode 0600
or 0400. Use a trusted PEM CA file. No passwords, URL paths, redirect
targets or query strings. The same kind may appear multiple times.
Run the following from the repository on the local Linux Podman host.

```sh
./quickstart.sh clair status --config "$HOME/.config/krino/services.json"
```

The CLI tests up to 12 configured instances, three at a time. The local
pair may be stopped when testing external services. Each command replaces
the previous check in the running dashboard. A status check without
`--config` shows local state only. Only aliases, service types, results and
a timestamp reach the authenticated dashboard. No hosts, tokens, certificates
or response bodies are sent to it. This is a point-in-time check.

| Kind | Fixed GET paths | Required result |
|---|---|---|
| clair | `/indexer/api/v1/index_state` | HTTP 200 and a nonempty JSON state string |
| clair-health | `/readyz` and `/healthz` | Both 200, empty ready response and health body `ok` |
| quay | `/health/endtoend` | HTTP 200 and a nonempty JSON services map with all values true |

Check origin, permissions and token expiry for access errors. Check the CA
chain and hostname for TLS errors. Verify the path on your product version
for an unexpected response. The launcher rejects redirects and refuses
to skip certificate verification. Test customer endpoints in an authorized
environment. A registry check is independent of Clair's own diagnostics.

## Findings and remaining work

Use **My assessments → Import evidence → Multi-engine results** for
[already exported results](unified-reporting.md#exchange-contract-for-krinoresultsv1).
The input is a Krino envelope containing the Clair report and matching
package and digest identities. A raw Clair response alone is insufficient.

Automatic workload submission, indexing and matching, direct Quay finding
synchronization, validated advisory updates and concurrent four-engine
workload acceptance remain open. The service checks contribute no scanner
votes. No external customer system, Windows or macOS runtime is certified
by the Linux and loopback tests.
