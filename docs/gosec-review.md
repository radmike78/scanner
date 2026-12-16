# Gosec v2.30.0 review evidence

Private review of main `3cf16c70102348c573457f4817206974f9cc2b5a`, Go 1.27.5 linux/amd64.
Original production scan of `./...` covered 176 files with 87 alerts and no Go errors.
Locations below are baseline file, line and column. V means a conditional vulnerability,
U an unsafe implementation corrected without claiming exploitation, F a false positive
at the identified call site. Several F sites were also simplified or hardened.
The applicable release decision remains in [release readiness](release-readiness.md).

| Rule | Baseline location | Class | Implementation and disposition |
|---|---|---|---|
| G101 | `pkg/brief/cwe.go:30:2` | F | Finding category credential_exposure is a classifier label. |
| G101 | `pkg/integrate/cloud.go:40:2` | F | Public Google OAuth endpoint URL contains no token. |
| G101 | `pkg/integrate/kinds.go:47:12` | F | Rancher help example is a masked placeholder. |
| G101 | `pkg/integrate/kinds.go:57:12` | F | AWS role descriptions are help text, values resolved separately. |
| G101 | `pkg/integrate/kinds.go:85:12` | F | Nutanix credential role names describe inputs only. |
| G101 | `pkg/integrate/kinds.go:115-119:12` | F | Registry help describes roles, with no credentials supplied. |
| G104 | `cmd/krino-platform/stage.go:59:3` | U | Projected credentials now propagate close failure alongside read failure. |
| G104 | `cmd/krino/admit.go:116:3` | U | Admission listener waits for shutdown, joins errors and closes on timeout. |
| G104 | `cmd/krino/cluster.go:154:3` | U | Cluster export now syncs and closes before private atomic publication. |
| G104 | `cmd/krino/main.go:1178:4` | U | CLI bundle export now checks sync and close before private atomic publication. |
| G104 | `cmd/krino/plan.go:123:3` | U | Ledger input joins close and decoding errors. |
| G104 | `cmd/krino/plan.go:233:3` | U | VEX export propagates close failure before replacement. |
| G104 | `cmd/krino/registryscan.go:192:3` | U | Registry progress writer returns flush errors. |
| G104 | `cmd/krino/report.go:213:3` | U | Rejected report input joins descriptor close errors in fileguard. |
| G104 | `internal/console/ledger.go:195:3` | U | Console ledger durability checks both sync and close before success. |
| G104 | `internal/console/lock_linux.go:23:3` | U | Failed advisory lock joins close failure while retaining the lock error. |
| G104 | `internal/evidencebatch/store_linux.go:78:3` | U | Rejected evidence directory joins descriptor cleanup error. |
| G104 | `internal/platform/store.go:101:3` | U | Failed database setup accounts for session cleanup without leaking connection details. |
| G104 | `pkg/admission/webhook.go:168:2` | U | Admission response encoding failure aborts HTTP delivery. |
| G104 | `pkg/kube/kube.go:196:3` | U | Kubernetes input joins read and close failures under the aggregate cap. |
| G104 | `pkg/redhatvex/index.go:242:3` | U | Failed index encoding joins temporary file cleanup failure. |
| G104 | `pkg/redhatvex/index.go:246:3` | U | Failed gzip finalization joins temporary file cleanup failure. |
| G104 | `pkg/redhatvex/index.go:386:3` | U | VEX remote status failure joins body cleanup error. |
| G104 | `pkg/redhatvex/index.go:430:2` | U | VEX archive name read checks body closure. |
| G104 | `pkg/redhatvex/index.go:508:5` | U | VEX record download includes close failure in the job error. |
| G104 | `pkg/report/workbook.go:74:2` | U | Workbook worksheet opening checks write immediately. |
| G104 | `pkg/report/workbook.go:78:3` | U | Workbook row opening propagates writer error. |
| G104 | `pkg/report/workbook.go:80:4` | U | Workbook cell prefix propagates writer error. |
| G104 | `pkg/report/workbook.go:95:2` | U | Workbook row terminator propagates writer error. |
| G104 | `pkg/report/workbook.go:99:2` | U | Workbook worksheet terminator and filter propagate write errors. |
| G104 | `pkg/threat/threat.go:173:3` | U | Intelligence HTTP status rejection checks body close. |
| G104 | `pkg/updateinfo/updateinfo.go:279:3` | U | Update metadata missing response joins close and typed failure. |
| G104 | `pkg/updateinfo/updateinfo.go:283:3` | U | Other update metadata HTTP failures join close errors. |
| G104 | `scripts/testdata/console_probe.go:82:3` | U | Denied authenticated probe checks response closure. |
| G104 | `scripts/testdata/console_probe.go:90:3` | U | Anonymous probe checks response closure. |
| G115 | `internal/enginecheck/check_linux_amd64.go:173:43` | U | Linux amd64 engine CPU quota parsed as positive signed quantity within range. |
| G115 | `internal/evidencebatch/adaptive_linux.go:53:12` | U | Clamp processor count before multiplication and compare signed capacity. |
| G115 | `internal/evidencebatch/adaptive_linux.go:53:23` | U | Bound quota and period to 52 positive bits before multiplying and narrowing within capacity. |
| G115 | `internal/evidencebatch/store_linux.go:77:54` | F | Cache directory UID comparison previously checked owner on Linux. Both sides now widen losslessly. |
| G115 | `internal/evidencebatch/store_linux.go:96:54` | F | Cache record UID comparison also widens both operands without narrowing. |
| G115 | `pkg/redhatvex/index.go:89:12` | U | VEX string interning uses native slice indices throughout. |
| G115 | `pkg/redhatvex/index.go:96:12` | U | VEX advisory number uses native slice index throughout. |
| G115 | `pkg/redhatvex/index.go:100:14` | U | VEX group posting uses native slice index throughout. |
| G115 | `pkg/rpmdb/header.go:190:19` | F | RPM signed field intentionally represents a signed bit pattern. Decode directly as signed big endian. |
| G115 | `pkg/rpmdb/sqlite.go:94:23` | U | SQLite physical page bounds use positive divisor and widened count. |
| G115 | `pkg/rpmdb/sqlite.go:113:17` | F | Root page was already checked positive and within uint32. Validate and convert the same local scalar. |
| G115 | `pkg/rpmdb/sqlite.go:197:89` | U | SQLite payload uses bounded size and counts required overflow pages without multiplying file counts. |
| G115 | `pkg/rpmdb/sqlite.go:225:15` | F | SQLite inline signed row ID is a two's complement bit pattern. Decode sign explicitly. |
| G115 | `pkg/rpmdb/sqlite.go:245:14` | F | SQLite overflow signed row ID uses the same signed bit pattern decoder. |
| G115 | `pkg/rpmdb/sqlite.go:335:22` | U | SQLite value length checks MaxInt and remaining body before conversion. |
| G115 | `pkg/rpmdb/sqlite.go:338:22` | U | SQLite blob size assignment occurs only after both length checks. |
| G204 | `internal/enginecheck/check_linux_amd64.go:127:9` | F | Startup verifier uses fixed prlimit and bwrap arguments and verified executable bytes, no shell. |
| G204 | `pkg/provenance/provenance.go:51:14` | U | Cosign verification now limits child runtime and output, discards diagnostics and resolves a trusted executable. |
| G204 | `pkg/verify/podman.go:61:9` | U | Podman launcher resolves a trusted executable, supplies argv directly and bounds streams and runtime. |
| G301 | `pkg/redhatvex/index.go:301:12` | U | VEX cache creates missing directories with mode 0700. Review existing directories separately. |
| G304 | `cmd/krino/plan.go:228:14` | V | Direct VEX create could truncate a symlink target. Reject links and replace only after synced private write. |
| G304 | `cmd/krino/plan.go:250:15` | U | Fix results now enumerate real fix directories, reject shared writers and read private regular files up to 1 MiB. |
| G304 | `cmd/krino/report.go:63:10` | U | Report input now validates the same bounded regular file across open. |
| G304 | `cmd/krino/results_linux.go:9:9` | F | Linux result helper already used NOFOLLOW and NONBLOCK. Consolidated under the parent handle with identity checks. |
| G304 | `internal/console/ledger.go:192:13` | F | Console ledger sync opens the selected state directory only. Verify identity and type on open. |
| G304 | `internal/console/lock_linux.go:17:12` | F | State lock opens the private directory, verifies ownership and uses flock. Directory identity is checked. |
| G304 | `internal/console/server.go:95:12` | U | Console input adds anchored open and size, privacy and identity checks. |
| G304 | `internal/enginecheck/check_linux_amd64.go:31:12` | F | Engine image reader accepts fixed tool basenames with digest verification or the process's own executable. |
| G304 | `internal/evidencebatch/adaptive_linux.go:71:47` | F | Resource reader received only fixed kernel paths. Use literals at each call. |
| G304 | `internal/platform/archive.go:144:12` | U | Audit archive sync checks selected directory identity. |
| G304 | `internal/platform/archive.go:161:15` | U | Audit archive open verifies private regular file and size up to 1 GiB. |
| G304 | `internal/platform/recovery.go:35:12` | U | Recovery dump reader verifies descriptor identity and expected size. |
| G304 | `internal/privatefile/read.go:21:15` | U | Private evidence reader uses anchored regular file and permission checks. |
| G304 | `pkg/bundle/bundle.go:39:12` | U | Bundle decoding has bounded 256 MiB input and strict end of document. |
| G304 | `pkg/cverecord/cverecord.go:200:14` | U | CVE cache limits records to 8 MiB and checks identity and timestamps, with private atomic writes. |
| G304 | `pkg/ingest/ingest.go:57:12` | U | Ingest uses bounded regular input up to 16 MiB. |
| G304 | `pkg/integrate/connect.go:71:14` | U | Connection CA bundle uses anchored regular file up to 4 MiB. |
| G304 | `pkg/integrate/discover.go:743:14` | U | Discovery CA bundle uses anchored regular file up to 4 MiB. |
| G304 | `pkg/integrate/onprem.go:165:24` | U | First on-premises CA path uses anchored regular file up to 4 MiB. |
| G304 | `pkg/integrate/onprem.go:201:13` | U | Second on-premises CA path uses anchored regular file up to 4 MiB. |
| G304 | `pkg/integrate/rancher.go:26:16` | U | Rancher CA bundle uses anchored regular file up to 4 MiB. |
| G304 | `pkg/kube/kube.go:191:16` | U | Kubernetes objects require regular inputs under an aggregate 64 MiB limit. |
| G304 | `pkg/kubeclient/kubeconfig.go:83:14` | U | Kubeconfig is private, regular and bounded to 4 MiB. Public certificate and private key paths have separate modes. |
| G304 | `pkg/kubeclient/kubeconfig.go:160:15` | U | Rotating token file is private and bounded to 1 MiB. Credential program failures are redacted. |
| G304 | `pkg/lifecycle/lifecycle.go:218:14` | U | Lifecycle cache checks size and time and replaces atomically. |
| G304 | `pkg/match/feedfile.go:44:12` | U | Feed input adds anchored regular file checks while retaining identity checks. |
| G304 | `pkg/redhatvex/index.go:156:12` | U | VEX gzip input bounded to 1 GiB and expanded data to 2 GiB with end-of-stream validation. |
| G304 | `pkg/registry/scope.go:26:15` | U | Registry credential scope requires private regular input up to 4 MiB. |
| G304 | `pkg/threat/threat.go:162:10` | U | Threat files limited to 128 MiB, expanded KEV to 64 MiB and EPSS to 128 MiB. Reject malformed data before publication. |
| G402 | `pkg/collect/image.go:217:31` | V | Registry skip-verification option allowed peer substitution. Reject it and require a valid chain, including on Kubernetes clients. |
| G407 | `internal/console/backup.go:79:50` | F | Console backup uses NewGCMWithRandomNonce. Nil caller nonce is mandatory and the library prepends fresh random bytes. |
| G407 | `internal/evidencebatch/store_linux.go:120:27` | F | Sealed evidence uses NewGCMWithRandomNonce with the same nil contract, plus authenticated scope. |

## Reproduction and limits

Run `go mod download`, `go mod verify`, `scripts/check_gosec.sh` and
`python3 -B -m unittest discover -s scripts`. Keep raw JSON private.
The standard scan requires zero alerts. A second pass with `-nosec=true`
must reproduce exactly the reviewed raw locations and reasons in
`scripts/gosec-reviewed.json`, with the reviewed file digests, equal coverage
and zero Go errors. Any drift requires a fresh code review. Never regenerate
the list from unreviewed results. The pinned tool is a development dependency.

The 13 residual raw sites include six labels, two random nonce calls,
the engine reader and launcher, Podman, the shared child launcher replacing the
direct Cosign call, and a previously annotated inventory offset guarded by
`v <= uint64(len(data))`. The latter was outside the original 87. Kubernetes
client verification and credential execution were also reviewed outside that
baseline. The two hardened launcher sites still use dynamic executables.
Administrators must control executable directories, PATH, environment, kubeconfig
and all parent directories. Do not opt into untrusted plugins. No raw scanner
output is evidence of independent approval.

Run `go test -race -count=1 -shuffle=on ./...` for these regression groups.
The checks exercise representative failures. Individual kernel close errors
and physical disk failures have not all been fault injected.

* G101, G204, G402 — TestSecretPublication, TestRejectUnsafeCredentials,
  TestPinnedImage, TestBoundedVersionOutput, TestBoundedCommand, TestChildBoundary,
  TestCredentialTrust and TestRegistryCertificateVerificationRequired.
* G104, G301, G304 — TestBoundedPrivatePublication, TestWebhookAbortsFailedResponse,
  TestWorkbookWriteFailure, TestOfflineIdentityBinding, TestRejectIncompleteIntelligence,
  TestFeedFailureIsAtomicAndRedacted and TestSealedRestart. Exercise authenticated
  storage and probes via `scripts/test_platform.sh docker sustained`.
* G115 — TestQuotaArithmetic, TestCompactLoadMatchesRecords, TestRecordBounds,
  TestSQLiteSignedBoundary and FuzzRecordColumns. Native indices can increase
  VEX index memory on 64-bit hosts. Repeat capacity tests on approved catalogs.
* G407 — TestArchive and TestEvidenceNonceAndScope exercise repeated sealing,
  distinct 96-bit prefixes and integrity failures. Follow the Go AEAD limit
  of at most 2^32 encryptions per key across writers. Rotate before the limit.
  Tests cannot establish fleet-wide key usage or randomness quality.

Use administrator-owned directories, mode 0600 for credentials, a verified
registry CA and validated Kubernetes TLS. Reissue insecure certificates.
Security engineering must independently review the dispositions, the runner
trust boundary, privilege separation, rotation and release configuration.
Other platforms, build tags, live provider credentials and external assurance
remain separate gates.

## Reproduction from the original checkout

A fresh export of 3cf16c70102348c573457f4817206974f9cc2b5a on Linux
amd64 produced 87 normal and 90 raw issues with v2.30.0. The 87 tuples
of rule, file, line and column matched the table exactly. Additional raw
issues were the checked function offset, legacy Kubernetes certificate bypass
and credential launcher. The latter two were removed or replaced in PR #57.

Rechecking G204 identified a further assumption. Absolute PATH entries
can still refer to a writable or current directory. On Linux the child
resolver now checks ownership and modes along the selected and canonical
paths, rejects direct placement in shared directories and excludes current
directory name lookup. TestProgramDirectoryTrust covers both direct and
symlinked targets. Provision tools under root or the service identity,
use a dedicated service account, protect all parents and never give that
identity untrusted code execution. Directory checks cannot protect against
an administrator or the same account replacing a file. Other systems still
need native permission review. This repeat analysis is internal.

### Lab preflight call site

A direct Podman invocation in the preflight prototype triggered G204. It was removed. The existing child launcher now shares its checked executable resolution, deadline, cancellation and bounded streams between Capture and Exchange. The existing reviewed call moved from line 73 to 87. The reason and number of approved sites are unchanged. Exchange adds up to 1 KiB of private stdin and a 4 KiB limit per stream. The new caller is pinned alongside the launcher. It supplies an absolute Podman path, a minimal environment, a fixed argument list with a validated full local image ID and a typed request through stdin. No shell is involved. The operator must still control the local account, configuration, hooks and image supply chain. Check TestChildBoundary, TestPrivateExchange, TestRejectBeforeDispatch and TestPreflightReceipt. Independent security review remains open.

### Offline file inventory caller

Review of G204 at the existing child launcher now includes
`internal/supply/syft.go`. The Linux amd64 caller checks an absolute,
trusted executable path and a compiled SHA-256 pin. It supplies a fixed
scan or conversion operation and a path in a fresh private directory.
Only an allowlisted basename is copied. The collector has a stripped
environment, one minute per command, 90 seconds overall and bounded
output. Keep its executable, working directory and account under operator
control. Use OS-level resource and network isolation for the external
parser. TestBoundedInputs and the private offline acceptance script cover
archive rejection and the real child. The registry caller's reviewed hash
changed only for the package comment distinguishing registry verification
from offline blob verification. No site or exception was added.
