# Scanning registries and gating what Kubernetes runs

Two pieces work together:

1. **`krino scan --registry`** lists the repositories and tags a registry
   integration can see, scans each new image digest once, and records the
   result in a store. Digests already in the store are not pulled again:
   `krino reeval` re-matches them when new CVEs are published.
2. **`krino admit`** is a Kubernetes validating admission webhook. Before the
   API server admits a workload, it asks the webhook, which looks each image
   up in the store and admits it, admits it with a warning, or refuses it.

An image Krino has not scanned is **unknown, not clean**: by default it is
refused when enforcing, and warned about when auditing.

An image is also refused when it holds a credential whose form leaves no
doubt, or a sign that something was put in it to do harm. See
[Credentials and signs of harm](credentials-and-harm.md).

```
krino integrate add registry quay --endpoint quay.io/acme --set username='acme+krino' \
    --set repositories='payments/*' --secret-stdin password
krino scan --registry quay --store ./store            # scan new digests, show verdicts
krino scan --registry quay --store ./store --enforce --fail-on deny   # as a CI gate
krino admit --store ./store --tls-cert tls.crt --tls-key tls.key      # the webhook (audit mode)
```

## Registry scanning

### What gets scanned

- **Repositories:** every repository the credential can list, narrowed by
  the endpoint's path (`quay.io/acme` means `acme/...`) and by
  `--set repositories=` globs (`team/*`, `payments/**`).
- **Tags:** those matching `--set tags=` (a regular expression, default
  every tag), newest first by version order (`1.10` after `1.9`, a release
  after its `-rc`, `latest` first), at most `--set max_tags=` per repository
  (default 10). Signature and attestation tags (`sha256-…`) are skipped.
- **Digests:** each tag is resolved to its digest with a HEAD request (which
  does not count against Docker Hub's pull limits); tags sharing a digest
  are scanned once. Multi-architecture images are scanned for
  `--platform` (default `linux/amd64`) and recorded under both the image's
  and the index's digest, so a tag resolves to the scan.

### How each registry is listed

Listing uses what the registry offers a read-only credential. When listing
is refused, name the repositories with `--set repositories=` and Krino scans
those, reporting the refusal as a gap.

| Registry | How repositories are listed | Least privilege for Krino |
| --- | --- | --- |
| Quay, Red Hat Quay | OCI catalog (filtered to what the robot sees) | Robot account with Read on the repositories |
| Harbor | Harbor API: projects, then repositories (Harbor's catalog is administrators only) | Robot account with "List Repository" and "Pull Repository" |
| Artifactory, Zot, distribution, other OCI registries | OCI catalog | Read-only user or token |
| Azure Container Registry | OCI catalog | AcrPull, plus a catalog permission (on ABAC-mode registries "Container Registry Repository Catalog Lister"); or name repositories |
| Amazon ECR | `ecr:DescribeRepositories` (SigV4) | `ecr:DescribeRepositories`, `ecr:GetAuthorizationToken`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` |
| Google Artifact Registry | Artifact Registry API (`dockerImages.list`) | `roles/artifactregistry.reader` on the repository |
| Docker Hub | Docker Hub API (`/v2/namespaces/NS/repositories`) | Personal or organization access token, Read-only |
| GitHub (ghcr.io) | GitHub packages API | Classic token with `read:packages` |
| GitLab | Not listable with a deploy token: name the repositories | Deploy token with `read_registry` |

ECR, ACR and Artifact Registry take their cloud credentials either from the
registry integration itself (`access_key_id`/`secret_access_key`,
`tenant_id`/`client_id`/`client_secret`, `service_account_key`) or from an
existing `eks`, `aks` or `gke` integration named with `--set via=NAME`.
A public registry needs no credential: `--set anonymous=true`.

### Verdicts and CI

Every run prints each image's decision under the policy `krino admit`
would apply (the same flags: `--enforce`, `--block-on`, `--unscanned`,
`--block-gaps`, `--max-age`):

```
DECISION  ACT  SCHEDULE  IMAGE                                    TAGS        WHY
warn      8    309       localhost:5055/shop/legacy@770cf07083e1  9.4         8 finding(s) to act on now: CVE-2025-15467 in openssl-libs ...
allow     0    10        localhost:5055/shop/web@469c9ea410b9     latest,1.0  scanned
```

`--fail-on deny` with `--enforce` makes the command a gate: it exits
non-zero when any image would be refused. `--format json` writes the
discovery and every verdict.

### Keeping it current

`--every 1h` keeps the command running: it scans each registry for new
digests, then runs `krino reeval` on the store so CVEs published since
reach images scanned before, and waits. That is how the scanner container
beside the webhook runs.

## The admission webhook

### What it checks

| Request | Checked? | Why |
| --- | --- | --- |
| Creating a Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, ReplicationController | Yes | This is the moment a workload's images are chosen |
| Updating one of them | Only images the update introduces | Scaling, relabelling or restarting an existing workload is not a new deployment of its images |
| Creating a bare Pod (no controller) | Yes | |
| Pods created by a controller | Always in enforcement, optional in audit with `--check-owned-pods` | Include ephemeral container updates. Test scale-up and drains in audit before enforcing |
| `kube-system`, `krino-system` | Never sent | A webhook that can block the control plane, or itself, can lock a cluster out |

Tags are resolved to digests (five-second timeout, cached for five
minutes) and looked up in the store, which the webhook re-reads every 30
seconds: an image scanned a minute ago is deployable a minute later,
without a restart.

### The policy

| Flag | Default | Meaning |
| --- | --- | --- |
| `--enforce` | off | Refuse failing images. Off: admit them with a warning that `kubectl` prints and the API server's audit log records. Start in audit mode |
| `--block-on` | `act` | Findings that fail an image: `act` (act now), `schedule` (also schedule), `none` |
| `--unscanned` | `deny` | An image with no scan, or whose tag cannot be resolved: `deny`, `warn`, `allow` |
| `--block-gaps` | off | Also fail images whose scan could not read everything |
| `--unread-models` | `deny` | An AI model file in a format that can run code when loaded, which Krino could not read: `deny`, `warn`, `allow`. See below |
| `--max-age` | `168h` | Fail results not re-matched for this long: `krino reeval` refreshes them |
| `--exempt-namespace` | `kube-system` | Admit without checks (repeatable) |

### AI model files

A check that passes what it could not read is no check. So an image is
refused when it holds an AI model file that:

- would run commands when loaded;
- is different from what the signature shipped with it says was signed;
- is in a format that can run code when loaded (Python pickle), and Krino
  could not read it, usually because it is larger than 256 MiB.

The first two follow `--block-on`. The third has its own switch,
`--unread-models`, because the way out is different: store the model in a
format that cannot carry code (safetensors, GGUF or ONNX), or decide that
you trust where the file came from and set `--unread-models=warn`.

### Break-glass

Emergency admission is disabled by default, including on upgrade. An
administrator can set `--break-glass-group=incident-responders` to require
an exact group in the API server's AdmissionReview userInfo. Restrict
group membership and impersonation separately. A reason on the object
or template is required, with at most 256 bytes and no control characters.
The API server evaluates each admission independently. Controllers do
not inherit a deployer's group. Test downstream pod creation in audit mode.

```yaml
metadata:
  annotations:
    krino.dev/break-glass: "INC-4211 hotfix approved by J. Doe"
```

It is admitted with a warning, and the API server's audit log records the
reason and what would have been refused (audit annotations
`images.krino.dev/break-glass` and `images.krino.dev/would-refuse`). The annotation alone confers no permission. The older lab observation below predates group enforcement.

### Installing it

```
kubectl apply -k deploy/admission
```

- **Grants no Kubernetes permission.** The ServiceAccount has no role
  binding and its token is not mounted: the API server calls the webhook,
  and the webhook calls nothing in the cluster. A test
  (`TestAdmissionInstallGrantsNothing`) keeps it so.
- **Registry credentials** go in the `krino-registries` Secret: the
  integrations file and the secret files it references. Use read-only
  robot or pull accounts.
- **Certificate** from cert-manager, which also injects the CA into the
  webhook configuration; `deploy/admission/certificate.yaml` says how to do
  it without cert-manager.
- **`failurePolicy: Ignore`**: if the webhook is down, workloads are
  admitted unchecked rather than the cluster refusing every deployment.
  Change it to `Fail` once it runs highly available, if refusing is the
  safer failure for you.
- One replica owns the `ReadWriteOnce` store. For several replicas, give
  them a `ReadWriteMany` volume.
- Build the image with the `Containerfile` at the root of the repository;
  no image is published yet.

## How it was tested

Against a real `kube-apiserver` and etcd (v1.34.1) configured to call
`krino admit`, with a real registry holding a UBI 9.4 image (8 act-now
findings), Alpine 3.23, and BusyBox, through `kubectl`:

| Scenario | Result |
| --- | --- |
| Deployment of the UBI 9.4 image, enforcing | Refused, naming CVE-2025-15467 (openssl, fixed in 3.5.1-7.el9_7) and CVE-2024-2961 (glibc) and how to break glass |
| Deployment of Alpine 3.23 | Created |
| Image in the registry that Krino had not scanned | Refused: "not scanned by Krino: its vulnerabilities are unknown, which is not the same as none" |
| Image that does not exist | Refused: its digest could not be resolved |
| UBI 9.4 with `krino.dev/break-glass` | Created, with a warning naming the reason |
| Scaling that deployment afterwards | Allowed (no new image) |
| Bare pod with the UBI 9.4 image | Refused |
| Same pod in `kube-system` | Created (never sent to the webhook) |
| BusyBox after `krino scan --registry` picked it up | Created within 30 seconds, without restarting the webhook |
| UBI 9.4 in audit mode | Created, with the reasons printed by `kubectl` as a warning |

The registry listing for Quay, ACR, Artifactory and plain registries (the
catalog) was tested against a real registry; Harbor, Docker Hub, GitHub and
ECR against local servers checking the documented requests, not live
accounts.
