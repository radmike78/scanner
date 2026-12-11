# Release readiness and development backlog

2026-12-11 · PR #1 · **Hold**. A successful validation job covers only the checks it runs.
The delivery plan remains the detailed backlog. Require fresh evidence for each release candidate.

| Priority | Gate | Evidence and next acceptance step |
|---|---|---|
| P0 | CI | 5d1077b added read-only validation on pushes and PRs. Verify the final GitHub job and required branch checks before merge. No deployment job. |
| P0 | Verification | 17f7467 fixes ignored runner errors and invalid inspect results. Fake runner only. Validate real timeouts, output limits, exact package versions and cleanup on an isolated rootless Podman host. |
| P0 | Task navigation | 938ebdd adds offline CLI guidance. Try `krino tasks`, `krino tasks "How do I verify a fix?"` and `krino tasks --all`. Web homepage, capability probes and interactive workflows remain open. |
| P0 | Coverage and reporting | Open. Validate mixed synthetic snapshots, provenance, non-detection, aliases, disputes, unknown risk inputs, history, remediation and authorized exports. No new engine integration or accuracy or concurrency benchmark in this change. |
| P0 | Supply chain | Open. Review exact tool and feed terms, dependency advisories, secrets and image findings. Require private OCI registry, signing identity, SBOM, provenance and offline verification. |
| P0 | Deployment | Open. Render Helm and Kustomize and test upgrades and rollback on disposable restricted Kubernetes and OpenShift restricted-v2 namespaces with network policy enforcement and arbitrary UIDs. |
| P1 | Remediation and infrastructure | Open. Require explicit approvals, rollback evidence, isolated worker, operator and runtime tests, Windows and Linux VM fixtures and disposable VMware, Nutanix and KubeVirt labs. |
| P2 | Enterprise, AI and compliance | Open. Require tenant and identity fixtures, audit and disconnected tests, GPU lab, inert model samples, provenance and licensed compliance content. |
| Release | Independent assurance | Open. Map OWASP Top 10 2025, API 2023 and ASVS controls to evidence. Require an isolated authenticated staging deployment, independent assessment and legal clearance. |

## Local evidence

Linux amd64, two CPU quota, Go 1.27.4 verified against the Go download checksum.
Base 580c511. Initial sandbox denied loopback fixture listeners. With local listeners enabled,
umask 0077 prevented creation of the intended world-readable test fixture. Explicit chmod now
exercises both modes. Production access checks were unchanged.

Before the verifier fix, seven invalid evidence cases passed and one was incorrectly classified
as a failed candidate. All eight now yield inconclusive in TestIncompleteVerification.
A build and race run overlapping edits failed during compilation. Discard those results.

At 938ebdd, `go mod verify` (unchanged lockfiles), `make lint`, `CGO_ENABLED=0 make build`,
CLI smoke checks and `go test -count=1 ./...` passed (43 packages with tests).
Fifty sequential CLI starts for the verification query during concurrent builds measured
16.36 ms p50 and 64.50 ms p95 wall time, 0.145 CPU seconds total and 9648 KiB maximum
child RSS using Python perf_counter and getrusage. This measures CLI startup only.

`go test -race -count=1 ./...` passed all 43 tested packages at 938ebdd.
The following bounded fuzz runs passed on unchanged parser sources during development.
Execution counts do not measure coverage.

- `go test ./pkg/rpmdb -run '^$' -fuzz '^FuzzRead$' -fuzztime 15s -parallel 2` ran 2,733 cases. Throughput stalled after three seconds. Investigate in a dedicated run.
- `go test ./pkg/collect -run '^$' -fuzz '^FuzzFunctionTableHeader$' -fuzztime 15s -parallel 2` ran 318,001 cases.
