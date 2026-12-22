# Third-party integration policy

Initial upstream repository license metadata reviewed 2026-12-11. This is not release clearance. Verify exact pinned source, notices, dependencies, rules, databases, trademarks and redistribution terms before shipping.

| Upstream | Reported license | Initial integration policy |
|---|---|---|
| aquasecurity/trivy | Apache-2.0 | Optional CLI or reviewed library |
| anchore/grype | Apache-2.0 | Optional CLI |
| anchore/syft | Apache-2.0 | Optional CLI or reviewed library |
| falcosecurity/falco | Apache-2.0 | Separate sensor; review kernel components and rules |
| OpenSCAP/openscap | LGPL-2.1 | Separate executable; review redistribution and relinking obligations |
| gitleaks/gitleaks | MIT | Optional CLI; redact secrets |
| VirusTotal/yara | BSD-3-Clause | Optional engine; review rules separately |
| Cisco-Talos/clamav | GPL-2.0 | Optional external executable; no linking into proprietary core |
| libguestfs/libguestfs | GPL-2.0 repository metadata | Isolated external worker; review per-component licenses |
| open-policy-agent/opa | Apache-2.0 | Optional policy engine |
| protectai/modelscan | Apache-2.0 | Isolated model worker |
| NVIDIA/garak | Apache-2.0 | Optional authorized AI testing worker |
| Azure/PyRIT | MIT | Optional authorized AI testing worker |
| sigstore/cosign | Apache-2.0 | Optional signature verifier |

No automatic download or redistribution until a version-specific review is recorded. Preserve notices and provide corresponding source where required. Process separation is not a blanket exemption from copyleft. Do not incorporate noncommercial content, proprietary rules or restricted feeds without permission. Maintain a release SBOM and third-party notices. Obtain legal review before commercial distribution.

## CI-only review · Gitleaks 8.28.0 · 2026-12-12

Reviewed the tagged [MIT license](https://github.com/gitleaks/gitleaks/blob/v8.28.0/LICENSE)
and [module manifest](https://github.com/gitleaks/gitleaks/blob/v8.28.0/go.mod)
including the Go git-diff parser, archive libraries and rule configuration
dependencies. Use only the standalone upstream linux_x64 release in a
read-only isolated CI checkout, with the built-in secret rules, redacted
output and no upload to an analysis service. No action license, paid rules,
credential validation requests or product runtime dependency. The upstream
release API records the archive SHA-256 as
`a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb`.
Require exact hash verification before use. This pin does not verify a publisher
signature. Do not ship the binary with Krino. Retain the MIT notice for
copies. Full transitive notice and security clearance remain open before
redistribution. Review the pin and upstream advisories before upgrades.

## CI-only review · actions/upload-artifact 6.0.0 · 2026-12-12

Reviewed GitHub's [MIT license](https://github.com/actions/upload-artifact/blob/b7c566a772e6b6bfb58ed0dc250532a479d7789f/LICENSE),
action metadata, Node 24 package manifest and upload entry point at commit
`b7c566a772e6b6bfb58ed0dc250532a479d7789f`. Uses the GitHub artifact,
core, glob, GitHub and io packages. No runtime dependency, advisory feed
or product redistribution. Keep only the generated module SBOM in the
private repository's Actions storage for seven days on successful main
pushes. No scanner reports, credentials, checkout or binary uploads.
Review transitive dependencies and bundled code again before upgrades.

## CI-only review · deployment and dependency checks · 2026-12-12

- [Kustomize 5.8.3](https://github.com/kubernetes-sigs/kustomize/blob/kustomize/v5.8.3/kustomize/go.mod),
  Apache-2.0. Reviewed the license and module manifest including API, kyaml,
  config and Cobra. Render only the local manifests with default load
  restrictions. No plugins, cluster credentials, Helm or apply operations.
- [govulncheck 1.11.0](https://github.com/golang/vuln/blob/v1.11.0/go.mod),
  Go BSD license. Reviewed the license and manifest including x/mod, x/tools,
  x/telemetry and x/sync. Use the Go vulnerability database for published
  dependency advisories. No remote upload of source or customer workloads.
  Use a local database copy and disable telemetry collection in CI.

Keep both tools outside the application module. Use exact module versions
and the Go checksum database. Do not redistribute tools or advisory feeds
with Krino. Transitive review and data redistribution rights remain open.

## Local startup diagnostics · 2026-12-12

Reviewed each tagged Apache-2.0 LICENSE and go.mod for a version-only
test using the upstream Linux amd64 releases.

| Upstream | Version | Selected dependencies | Archive or binary SHA-256 from GitHub release metadata |
|---|---|---|---|
| [Trivy](https://github.com/aquasecurity/trivy/tree/v0.77.0) | 0.77.0 | Cobra, trivy-db and ecosystem version libraries | `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` |
| [Grype](https://github.com/anchore/grype/tree/v0.122.1) | 0.122.1 | Clio, Syft, Cobra | `f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538` |
| [Clairctl](https://github.com/quay/clair/tree/v4.9.0) | 4.9.0 | Claircore, pgx, urfave/cli | `202ba386620bb8720631e34381fa24621536045ff898dd6d08a3b64ee3d52328` |

Operator-supplied executables only. No automatic installation, advisory
data, registry access or product redistribution. This review is scoped
to local diagnostics. Hashes check artifact identity. Publisher signature
verification, transitive license and notice review, source modifications,
trademarks, feed terms and legal clearance remain open before distribution.
Retain upstream notices where supplied. Clairctl is the client component.

## Disposable OCI fixture · 2026-12-12

The test harness reuses the locked google/go-containerregistry v0.22.1
module. Reviewed the module's Apache-2.0 LICENSE and go.mod. The in-memory
registry and client are test dependencies only for this worker. No module
change, external fixture, feed or new redistribution. The scratch worker
uses the Go standard library. Docker and Podman are operator-supplied test
runtimes. Preserve applicable notices and review the actual toolchain and
image before any distribution.

## Fixed metadata comparison in private CI · 2026-12-12

Expanded the reviewed use of Trivy 0.77.0 and Grype 0.122.1 (Apache-2.0,
release archive pins above) to offline CycloneDX matching for two fixed test
records. The CI job verifies archive and executable SHA-256 values, keeps
license files during testing and removes the temporary context. No binaries
or databases are shipped, published, cached between jobs or uploaded.
No npm packages are downloaded. See scripts/metadata_pair.sh for exact pins.

- The Trivy v2 DB OCI layer from the Aqua mirror and the Anchore Grype
  v6.1.10 archive come from their public distribution endpoints. Verified
  against the OCI manifest layer digest and Grype active listing checksum.
  Digest checks do not establish publisher identity or grant redistribution
  rights. Use the data only for the private regression. Both tools carry
  overlapping GitHub advisory intelligence and other providers with
  separate terms. Retain database age and integrity checks.
- The native fixture records factual identifiers, version ranges, dates and
  a CVSS vector from [OSV](https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h)
  for [GitHub's advisory](https://github.com/advisories/GHSA-xvch-5gv4-984h)
  (GitHub Advisory Database, CC BY 4.0). Projection omits narrative, version
  enumeration and links. No dependency code is included.
- Refresh archive pins, imported metadata references and test expectations
  together after review. Database access, provider-specific terms,
  attribution, transitive dependencies, signature checks and commercial
  redistribution require separate approval before distribution.

## Private refresh review · 2026-12-12

The refresh proposal uses the Python standard library and the runner's
curl. No new product dependency. Review Trivy schema 2 at the fixed
aquasecurity/trivy-db GHCR path using TLS and a short-lived public pull
token. Require the same layer size and digest from the aquasec/trivy-db
Google mirror. Checked the upstream publication workflow. The two registry
observations concern the same producer. Grype uses the Anchore HTTPS
active listing and checksum with the already reviewed schema v6.1.10.
These checks authenticate the transport and pin content. Independent
publisher signatures, transitive license review and redistribution rights
remain open. Preserve the existing private regression scope.

### Offline results compatibility

The [v1 exchange](unified-reporting.md#import-saved-scanner-results) reuses
the existing Trivy and Grype JSON readers. Its Clair mapping follows the
[VulnerabilityReport data model](https://github.com/quay/claircore/blob/v1.5.48/vulnerabilityreport.go)
referenced by [Clair v4.9.0](https://github.com/quay/clair/blob/v4.9.0/go.mod).
This change adds no runtime dependency, service, copied scanner code or
redistributed database. Synthetic compatibility tests cover a strict subset.
Live service compatibility, database terms and rights to store or redistribute
upstream content still require separate review.

## Private manifest tests · 2026-12-13

Kubernetes label matching reuses the project's existing Apache-2.0
apimachinery v0.37.3. The CLI now links its selector support, klog/v2,
k8s.io/utils and go-logr/logr. Their source trees contain Apache-2.0
licenses. Review notices and transitive obligations with counsel before
distribution. No third-party model content or benchmark policy data is
included.

Helm is a test tool only. The project does not bundle it, distribute a
modified binary, load untrusted charts or access a remote cluster for
rendering. Inspect the separate scripts/helm module and checksums for the
development dependency inventory. Upstream Helm v4.3.3 carries Apache-2.0.
A local binary check of the upstream Linux amd64 artifact reported seven
advisories in Go 1.27.4, x/net v0.62.0 and x/crypto v0.58.0. The upstream
binary is ineligible for CI. Local rendering comparisons with upstream
v3.20.2 and v4.3.3 used only the checked-in synthetic chart. Neither
artifact is a deployment recommendation.

The private test build uses Go 1.27.5, the Go checksum database, Helm module
v4.3.3, x/net v0.64.0 and x/crypto v0.61.0. Verify the locked graph and use
the same validated Go advisory archive as the application to check the
resulting binary before chart execution. Stop on any failed check. The
script isolates plugin, config and cache paths. Do not use this private
test build for cluster administration. Transitive license review, release
signing and approved customer toolchains remain separate release gates.

### Host OpenSSL for private CLI evidence

The verification command uses an administrator-installed OpenSSL 3.x binary.
Local review covered OpenSSL 3.5.7, the OS package copyright statement
(Apache-2.0) and declared libc6 and libssl3t64 dependencies. CI uses the
runner's OpenSSL for an ephemeral-key test only. No key or cryptographic
package is bundled. Use an administrator-controlled executable search path
and updated OS packages, with independent legal and cryptographic review
before distribution. This is not FIPS validation.

### PostgreSQL assessment service

Reviewed github.com/lib/pq v1.12.3, MIT with no external Go module requirements.
The existing tools lock carried the same module checksum. Its license and
copyright are preserved in third_party/lib-pq/LICENSE. Include this notice
with the platform binary. The standalone CLI has no linked database driver.
PostgreSQL 17.12 from signed Debian packages is an external test service
under the PostgreSQL License. No server, database or vendor data is bundled.
CI uses runner-provided PostgreSQL tools in a disposable directory. Review
the chosen database distribution, version, licenses, hardening and service
terms separately before deployment.

### Optional offline Clair service · 2026-12-14

[Project Quay Clair 4.9.0](https://github.com/quay/clair/tree/v4.9.0)
is Apache-2.0. Reviewed the upstream LICENSE, Dockerfile, go.mod,
initialization and introspection paths. Direct dependencies include
ClairCore 1.5.48, config 1.4.3, pgx 5.7.6 and go-jose 3.0.4. The upstream
service image includes a UBI runtime. Preserve Red Hat terms, upstream
notices and component licenses. The opt-in Linux lab uses the Project
Quay 4.9.0 manifest digest returned by the official Quay tag registry
and the existing PostgreSQL 17 Alpine pin from the evaluation profile.
No redistribution, copied upstream code, updater downloads, credentialed
registry or production use. Digest checks establish identity only.
Review publisher signatures, current security patches, transitive component
and OS notices, advisory data rights and Red Hat subscriptions separately
before enabling other uses. The service test uses only empty databases.

The connection checks reference [Clair's index state API](https://github.com/quay/clair/blob/v4.9.0/httptransport/indexer_v1.go)
and [health endpoints](https://github.com/quay/clair/blob/v4.9.0/introspection/server.go).
The Quay contract follows [upstream routes](https://github.com/quay/quay/blob/29cb58f49adedbd694da63e67df6b70f4a47d4af/endpoints/web.py)
and [health results](https://github.com/quay/quay/blob/29cb58f49adedbd694da63e67df6b70f4a47d4af/health/healthcheck.py).
The implementation uses standard library clients. No Quay client code,
image, credential or subscription is bundled. Verify per-version support
on the administrator's authorized Red Hat Quay deployment.

### Concurrent synthetic comparison · 2026-12-15

For this opt-in test only, the launcher verifies the previously reviewed
Trivy 0.77.0 and Grype 0.122.1 release and executable SHA-256 pins,
preserves their LICENSE files and removes its local image after use.
It uses the same pinned Clair 4.9.0 and PostgreSQL images as the local
service. Reviewed the ClairCore 1.5.48 JSON update and Python matching
model, Trivy DB revision 47cac51ea952 and Grype schema 6.1.10
(Apache-2.0). The build-only Bolt database generator uses bbolt 1.5.0
(MIT, x/sys 0.45.0 under BSD terms) via a separate checksummed module.
No generator is included in the runtime. No public or customer advisory
archive, live feed, target image, registry credential or private result
enters this check. The original private feed regression is unchanged.
Krino creates its own explicitly synthetic rule and inert marker package
with no third-party code. No commercial redistribution, production use
or independent signature review is implied.

### Local inventory and offline signature tools

Optional, operator-supplied Linux amd64 tools checked on 2026-12-16.
Release asset SHA-256 matched the GitHub release digest and upstream
checksum list. This is an integrity check against those sources. Independent
publisher authentication, full dependency and notice review and permission
to redistribute remain release gates. No tool binaries or databases ship
with this change. Preserve applicable Apache-2.0 notices.

| Tool | Release asset SHA-256 | Executable SHA-256 |
|---|---|---|
| [Syft 1.57.2](https://github.com/anchore/syft/releases/tag/v1.57.2) Linux amd64 tar.gz | `ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b` | `17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5` |
| [Cosign 3.1.6](https://github.com/sigstore/cosign/releases/tag/v3.1.6) Linux amd64 binary for private acceptance | `318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6` | Same as asset |

### Offline Python compatibility trial

Test-only public universal wheels use exact SHA-256 pins in deploy/automation/image/pythonlock.py. Requests 2.32.3 and 2.32.4 use Apache-2.0, charset-normalizer 3.4.2 and urllib3 2.5.0 use MIT, idna 3.10 uses BSD-3-Clause and the two certifi releases retain their CA bundle license notices. The idna wheel includes LICENSE.md even when Syft emits no license assertion. Preserve upstream notices. No wheels are vendored, added to the management runtime or published with the review packet. The pins support isolated historical testing only. Require fresh compatibility, licensing, advisory and vendor-support review before any different use or distribution.

### Kubernetes validation in the evaluation image

Manifest review also links these four modules in krino-platform. The
image builder includes their root Apache-2.0 LICENSE files. The pinned
sources reviewed were apimachinery v0.37.3, klog/v2 v2.140.0, k8s.io/utils
v0.0.0-20261023123148-ca04ba58ecab and go-logr/logr v1.4.4. None shipped
a root NOTICE. Release and distribution review remains separate.

### Optional AI model connection in the CLI · 2026-12-22

`krino assess --model NAME --chat` lets a reader ask a model the customer
connects about what a report shows, and `--model-explain` saves that
model's explanation in the report. The Claude provider uses Anthropic's own Go client,
[anthropic-sdk-go v2.26.0](https://github.com/anthropics/anthropic-sdk-go/tree/v2.26.0),
Apache-2.0 from v2.0.0 with an MIT notice kept for earlier code
(LICENSE and LICENSE-MIT). The OpenAI-compatible and Azure providers use
Krino's own small client and add no module.

The SDK links sixteen further modules into `cmd/krino` only. Reviewed the
root license file of each pinned version in the module cache:

| Module | Version | License |
|---|---|---|
| github.com/tidwall/gjson, match, pretty, sjson | v1.18.0, v1.1.1, v1.2.1, v1.2.5 | MIT |
| github.com/buger/jsonparser | v1.1.2 | MIT |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT |
| github.com/invopop/jsonschema | v0.14.0 | MIT (COPYING) |
| github.com/standard-webhooks/standard-webhooks/libraries | v0.0.1 | MIT |
| github.com/bahlo/generic-list-go | v0.2.0 | BSD-3-Clause |
| github.com/pb33f/ordered-map/v2 | v2.3.1 | Apache-2.0 |
| github.com/go-logr/stdr | v1.2.2 | Apache-2.0 |
| go.opentelemetry.io/otel, otel/metric, otel/trace, auto/sdk | v1.41.0, v1.41.0, v1.41.0, v1.2.1 | Apache-2.0 |
| go.yaml.in/yaml/v4 | v4.0.0-rc.2 | MIT and Apache-2.0 (LICENSE, NOTICE) |

None is linked into `krino-platform` or any other binary: the platform
image's module allowlist in scripts/platform_image.py is unchanged. The
CLI grows from about 30 MB to about 59 MB and from 27 to 44 linked
modules. go.yaml.in/yaml/v4 is a release candidate. No telemetry exporter
is configured: the OpenTelemetry modules are API packages the SDK imports,
and Krino sets up no provider.

The client is built with `option.WithoutEnvironmentDefaults()`, so
ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS and ambient credentials do
not change where requests go or what they carry. No model, weights or
prompt library is bundled. Nothing is sent unless a command names a model
connection. This is initial license metadata, not release clearance:
review notices, transitive updates and each provider's service and data
terms before distribution. If the footprint is not acceptable, the Claude
provider can be replaced by a direct client in pkg/model/anthropic.go
without changing the rest.
