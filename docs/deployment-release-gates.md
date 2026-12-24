# Deployment and security release gates

Existing Containerfile and Kustomize manifests are starting points, not verified releases. Preserve the existing privilege separation and tests. Target rootless Podman, Kubernetes restricted Pod Security and OpenShift restricted-v2 SCC. Never relax default SCCs or mount a host container socket into the core. Use isolated explicitly authorized build/runtime workers where elevated permissions are unavoidable.

Before merging deployment changes: run gofmt, go vet, go test ./..., race tests on supported platforms, dependency vulnerability review, manifest rendering and privilege tests. Before release: build OCI image from digest-pinned bases, generate SBOM, scan and sign image and provenance, verify signatures offline, test arbitrary nonroot UID and read-only root filesystem with explicit writable volumes, resource limits, seccomp RuntimeDefault, dropped capabilities, no privilege escalation, least-privilege RBAC, network policy and secret redaction. Test actual rootless Podman, Kubernetes and OpenShift installations, upgrades and rollback. No claim of compatibility for untested features.

Keep scanners and optional agents independently deployable. Do not run nested privileged Podman inside the core; use an isolated authorized verification worker. Keep Windows HostProcess and Linux runtime grants opt-in. No production auto-remediation without approval. Threat-model untrusted image archives, scanner output, model artifacts, registry credentials, SSRF, decompression limits, command injection, tenant isolation and supply-chain integrity. Record evidence and exceptions for every release gate. No automatic merge on missing or failed tests.

## Reproducing the validation checks

Use a clean, full checkout on Linux amd64 with Git, Go as pinned in go.mod,
Python 3.11+, curl, tar and sha256sum. Use an isolated workspace without
credentials. Tool versions and data sources are in
[third-party policy](third-party-integration-policy.md). Commands assume
the working directory is the project root.

```sh
export GOTOOLCHAIN=local
go mod download
go mod verify
scripts/check_secrets.sh
scripts/dependency_checks.sh
go test -count=1 ./deploy
make lint
CGO_ENABLED=0 make build
python3 -B -m unittest discover -s scripts
python3 -B scripts/build_evidence.py /tmp/krino.cdx.json
make test
go test -race ./...
```

`scripts/check_secrets.sh` checks twice. The files as they are now are
checked with no exceptions at all. The history is checked against
`scripts/secrets-reviewed.txt`, which lists, one exact place at a time and
each with its reason, findings in past commits that a person has looked at
and found harmless. History cannot be edited once published, so that list
is the only way such a finding stops failing the check. Adding to it is a
decision for the owner.

`scripts/dependency_checks.sh` refuses a Go vulnerability database that the
Go team last changed more than fourteen days ago.

The history check uses pinned Gitleaks default rules on commits reachable
from HEAD. Tool logs stay private and temporary. Treat a failure as blocking.
Investigate locally with a redacted report under access control. Revoke any
exposed credentials. Never paste findings into CI logs.

The deployment job renders both Kustomizations locally. Separate Go tests
check source manifests. The job downloads the public Go advisory archive
over HTTPS, rejects oversized, stale (over seven days), future or malformed
input, and runs govulncheck locally with the Go proxy disabled. The seven-day
window is a CI freshness limit. A stale index requires investigation. The
recorded archive hash supports comparison across runs. Authenticating a
disconnected feed requires separate signed metadata and rollback checks.

The CLI build check matches the revision, clean tree, toolchain, target,
module identities and sums. Retain the generated CycloneDX 1.6 SBOM and
its binary digest alongside the run ID. The workflow retains the SBOM on
private main pushes for seven days. This evidence is unsigned and limited
to the linked Go modules and standard library. It does not cover the final
OCI filesystem or establish SLSA provenance.

The workload requests and limits in operator and admission are initial
defaults. Validate throttling, eviction, disk usage, read-only paths and
temporary space under representative load before rollout. No change to
cluster privileges or SCCs is required by these source checks.
