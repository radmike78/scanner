# Integrations: connecting Krino to clusters and registries

An integration tells Krino where a cluster or registry is and how to
authenticate to it. With one in place, `krino scan --cluster NAME` finds every
image running in the cluster, scans each one by digest, and works out which
workloads run it and how they are exposed. Registry integrations let any scan
pull private images.

Three rules hold for every platform:

1. **Krino never grants itself anything.** `krino integrate grant NAME` prints
   the exact steps for an administrator to review and apply. Krino has no
   permission to create roles or bindings, and never asks for one.
2. **Read-only, and no Secrets.** The grant is the `krino-reader` role:
   `get`, `list` and `watch` on the objects a scan reads, and nothing else.
   It cannot read Secrets, exec into pods, start workloads or change anything.
   Read access to RBAC objects, which is needed to describe blast radius, is a
   separate opt-in (`--include-rbac`).
3. **Credentials are referenced, not stored.** The integrations file holds
   `env:NAME` or `file:/path` references, never a token or password. A
   referenced file must not be readable by group or others.

## The workflow

```
krino integrate kinds                                  # what each platform needs
krino integrate add KIND NAME --endpoint URL [--set k=v]... [--secret role=env:VAR|file:PATH | --secret-stdin role]
krino integrate grant NAME [--include-rbac] [--principal ID]   # an administrator applies this
krino integrate check NAME                             # proves the connection and the permissions
krino scan --cluster NAME                              # scan everything running
krino plan --bundle cluster-NAME.json --k8s cluster-NAME.objects.json
```

`--secret-stdin token` reads the secret from standard input and saves it to
`~/.config/krino/secrets/NAME.token` with mode 0600, so it never appears on a
command line or in shell history. The integrations file is
`~/.config/krino/integrations.json` (mode 0600, directory 0700). You can
point elsewhere with `$KRINO_INTEGRATIONS` or `--file`.

### What `check` verifies

`krino integrate check` connects with the stored credential and asks the API
server, through SelfSubjectAccessReview, whether this identity may do each
thing a scan needs. It never assumes. It reports three outcomes:

- **ready**: every required permission is held. Optional ones, such as RBAC
  read or CronJobs, are listed when missing, along with the part of the plan
  that will be missing as a result.
- **NOT READY**: a required permission is missing. The command fails and
  tells you to apply the grant.
- **OVER-PRIVILEGED**: the identity holds something a scanner should not have,
  such as reading Secrets, exec into pods, creating pods, binding or
  escalating roles, impersonation, minting ServiceAccount tokens, the kubelet
  proxy, or wildcard (cluster-admin) access. The scan still runs. Krino uses
  none of these permissions, and it tells you to bind the identity to
  `krino-reader` only.

It skips checks for APIs the cluster does not serve, such as OpenShift Routes
on a cluster that is not OpenShift. `scan --cluster` runs the same check first
and refuses to scan when the identity is not ready.

Example output for the role produced by `grant`:

```
connected to https://api.prod.example:6443 (Kubernetes v1.34.1) as system:serviceaccount:krino-system:krino-reader
ready to scan: every required permission is held
✓  list pods (core)                       required  find every running image and the digest it runs
...
✓  list secrets (core)                    excess    correctly not held: reads every Secret in the cluster
✓  anything on anything (*/*/*)           excess    correctly not held: has wildcard (cluster-admin-like) access
```

## Platforms

Each section covers how Krino authenticates, what to add, what the
administrator grants, and how to revoke access.

### Any Kubernetes distribution (`kubernetes`)

This covers upstream Kubernetes, k3s, RKE2, kind, Talos, Charmed Kubernetes,
NKP, TKG with a ServiceAccount, and anything else that runs a standard API
server.

**Credential:** a ServiceAccount token, or a kubeconfig.

```
krino integrate add kubernetes prod --endpoint https://api.prod.example:6443 \
    --set ca_file=/etc/krino/prod-ca.pem --secret-stdin token
krino integrate grant prod            # the administrator applies this
```

The grant creates the namespace `krino-system`, the ServiceAccount
`krino-reader` (token automount off), the ClusterRole `krino-reader` and a
ClusterRoleBinding. The administrator then issues a token:

```
kubectl create token krino-reader -n krino-system --duration=24h
```

Short-lived tokens are safer. The API server caps `--duration`, and a token
cannot be shorter than 10 minutes. For an unattended scanner that cannot
rotate, the grant shows the documented long-lived token Secret as an
alternative. Krino re-reads the token file every five minutes, so writing a
new token into it rotates the credential without restarting anything.

**Kubeconfig instead of a token:**
`--set kubeconfig=/path --set context=NAME`. Exec credential plugins (such as
`aws`, `kubelogin` or `gke-gcloud-auth-plugin`) run a program named in the
file, so they are refused unless you add `--set allow_exec=true`. Use a private regular kubeconfig and token files (0600), and a trusted
absolute plugin path or administrator-controlled PATH. The API client
requires verified TLS even for older profiles with `allow_insecure=true`.
Install the cluster CA before connecting. The legacy `auth-provider` form is not supported.

**Revoke:** `kubectl delete clusterrolebinding krino-reader` (and
`kubectl delete namespace krino-system`). The next `check` reports NOT READY.

### Red Hat OpenShift (`openshift`)

This works the same way as `kubernetes`, with OpenShift additions:

- The API endpoint is `https://api.CLUSTER.DOMAIN:6443`. The CA is the
  cluster's internal CA (`certificate-authority-data` in an admin kubeconfig),
  unless a named certificate has been configured for the API.
- `krino-reader` adds `routes` (`route.openshift.io`), which count as
  exposure, and `clusterversions` (`config.openshift.io`), which record the
  release.
- Tokens: `oc create token krino-reader -n krino-system --duration=24h`.
  Do not depend on auto-generated ServiceAccount token Secrets: OpenShift
  stopped creating the API token Secret in 4.11 and the registry one in 4.16.
- To bind with `oc`:
  `oc adm policy add-cluster-role-to-user krino-reader -z krino-reader -n krino-system`.
- Prefer `krino-reader` to the built-in `cluster-reader`. `cluster-reader`
  does not include Secrets, but it is broader than a scan needs, and operators
  can add rules to it through aggregation. `check` would show any Secret
  access either way.
- OpenShift's own images, and most images built for it, are RHEL or UBI
  based. Krino reads their rpm databases and matches each package by the
  Red Hat product it came from (see [scanning.md](scanning.md#rpm-images)),
  so an `openshift-clients` rpm is judged by OpenShift advisories. OKD images
  are CentOS Stream based and are matched approximately, and say so.
- Registries: use a registry service account for `registry.redhat.io` and a
  robot account for Quay (see below), not the cluster's global pull secret.
  That secret holds every registry credential the cluster has, plus
  telemetry tokens.

### SUSE Rancher (`rancher`)

**Method:** Rancher's Kubernetes API proxy,
`https://RANCHER/k8s/clusters/CLUSTER_ID`, with a Rancher API key. Rancher
authenticates the key and acts on the downstream cluster as the key's user.
Access is therefore a Rancher role, not a binding inside the cluster.

```
krino integrate add rancher rke2-prod --endpoint https://rancher.example.com \
    --set cluster=c-m-7xk2p9qz --secret-stdin token
krino integrate grant rke2-prod --principal u-abcde
```

The grant does three things:

1. Creates a Rancher user with only the global role **User Base**. Not
   Standard User, which can create clusters.
2. Applies a cluster `RoleTemplate` holding `krino-reader`'s rules, plus a
   `ClusterRoleTemplateBinding` for each cluster.
3. Has that user create an API key **scoped to the cluster**, with an expiry.

Copy the Bearer Token: `token-xxxxx:yyyy`, or `ext/token-xxxxx:yyyy` on
Rancher 2.12 and later. Both forms work.

Give `cluster` as the cluster ID (`c-m-…` or `c-…`, shown in the cluster's
URL). A cluster-scoped key can only reach that cluster's Kubernetes API, and
cannot call Rancher's `/v3` API that a display name would need for lookup.
Never use Cluster Owner: it grants `*/*/*`, which includes Secrets.

**Alternative:** treat each downstream cluster as `kubernetes`, with its own
ServiceAccount. This bypasses Rancher entirely.

**Revoke:** delete the API key or the user in Rancher.

### Amazon EKS (`eks`)

**Method:**

1. AWS credentials, optionally assuming a role, call `eks:DescribeCluster` for
   the endpoint and CA.
2. Krino builds the EKS bearer token itself: a presigned STS
   `GetCallerIdentity` URL bound to the cluster name, the same token
   `aws eks get-token` produces. It is valid for about 15 minutes and is
   rebuilt as needed. No `aws` CLI or exec plugin is involved.

```
krino integrate add eks prod --set region=eu-west-1 --set cluster=prod \
    --set role_arn=arn:aws:iam::123456789012:role/krino-scanner \
    --secret access_key_id=env:AWS_ACCESS_KEY_ID --secret secret_access_key=env:AWS_SECRET_ACCESS_KEY
krino integrate grant prod --principal arn:aws:iam::123456789012:role/krino-scanner
```

The grant has three parts:

- An IAM policy with `eks:DescribeCluster`, `eks:ListClusters`,
  `ecr:GetAuthorizationToken`, and pull-only ECR actions.
- An **access entry** mapping the role to the Kubernetes group
  `krino-readers`. The cluster's authentication mode must be `API` or
  `API_AND_CONFIG_MAP`.
- `krino-reader` bound to that group.

Do not associate `AmazonEKSAdminViewPolicy`: it includes Secrets.
`AmazonEKSViewPolicy` alone cannot read RBAC.

Notes Krino reports: a public endpoint open to `0.0.0.0/0`, and clusters still
using the `aws-auth` ConfigMap.

**Registries:** ECR images in a cluster scan are pulled with an ECR
authorization token from the same credentials.

**Revoke:** `aws eks delete-access-entry`.

### Azure AKS (`aks`)

**Method:**

1. A Microsoft Entra service principal gets an ARM token and reads the
   cluster.
2. Krino calls `listClusterUserCredential` for the endpoint and CA.
3. It requests an Entra token for the AKS server application
   (`6dae42f8-4368-4678-94ff-3960e28e3630`). This is what `kubelogin` does,
   without running it.

```
krino integrate add aks prod --set tenant_id=... --set client_id=... \
    --set subscription_id=... --set resource_group=rg --set cluster=prod \
    --secret client_secret=env:AZURE_CLIENT_SECRET
krino integrate grant prod --principal <service principal object id>
```

The grant has three parts:

- **Azure Kubernetes Service Cluster User Role**, to fetch the address and CA.
- **Azure Kubernetes Service RBAC Reader** (Azure RBAC clusters), or
  `krino-reader` bound to the service principal's object ID (Kubernetes RBAC
  clusters).
- **AcrPull** on registries.

Krino **refuses clusters without Entra ID integration**: their "user"
credential is a static, admin-equivalent certificate. It never calls
`listClusterAdminCredential`. It also notes when local accounts are still
enabled.

**Registries:** ACR images are pulled by exchanging the Entra token for an ACR
refresh token.

### Google GKE (`gke`)

**Method:** a service-account key signs a JWT, which is exchanged for an
OAuth token. Krino reads the cluster from the GKE API and authenticates to
it with that token.

```
krino integrate add gke prod --set project=p --set location=europe-west1 --set cluster=prod \
    --secret service_account_key=file:/etc/krino/gke.json
```

The grant has three parts:

- `roles/container.clusterViewer`, which gives the address and CA and nothing
  inside the cluster.
- `krino-reader` bound to the service account's email.
- `roles/artifactregistry.reader` per repository.

Prefer this to the broader `roles/container.viewer`.

### Nutanix (`nutanix`)

**NKP (Nutanix Kubernetes Platform):** once you have access it is standard
Kubernetes. Add it like `kubernetes`, with a ServiceAccount token or a
kubeconfig:

```
krino integrate add nutanix nkp-prod --endpoint https://nkp-api.example:6443 \
    --set ca_file=ca.pem --secret-stdin token
```

Do not use the Cluster API admin kubeconfig Secret
(`CLUSTER-kubeconfig` in the workspace namespace): it is cluster-admin.

**NKE (Nutanix Kubernetes Engine, formerly Karbon):** Krino asks Prism Central
for a kubeconfig on every connection
(`GET /karbon/v1/k8s/clusters/NAME/kubeconfig`, HTTP Basic with a Prism
Central user). The kubeconfig token lasts about a day, and Krino keeps it in
memory only.

```
krino integrate add nutanix nke-prod --endpoint https://prism-central.example:9440 \
    --set mode=nke --set cluster=prod --set username=krino-svc \
    --set ca_file=pc-ca.pem --secret password=env:PC_PASSWORD
```

The kubeconfig grants nothing by itself. Bind `krino-reader` inside the
cluster to the Prism Central user, and give that user Prism Viewer in Prism
Central. NKE is superseded by NKP, so check Nutanix's end-of-life list.

### VMware vSphere Kubernetes Service / TKG (`vsphere`)

**Method:** what the `kubectl vsphere login` plugin does, without running it:

1. `POST https://SUPERVISOR/wcp/login` with the SSO user and password.
2. The Supervisor returns a session token, valid for about 10 hours, and for
   a workload cluster also its address and CA.

Krino logs in again on every run.

```
krino integrate add vsphere vks-prod --endpoint https://10.0.0.10 \
    --set username=krino@vsphere.local --set namespace=team-a --set guest_cluster=prod \
    --set ca_file=supervisor-ca.pem --secret password=env:VSPHERE_PASSWORD
```

The endpoint is the Supervisor's control-plane address, not vCenter. The
grant has two parts:

- **Can view** on the vSphere Namespace, which allows login and nothing
  inside the clusters.
- `krino-reader` bound inside the workload cluster to `sso:USER@DOMAIN`.

Do not use Can edit or Owner. Without a CA file, Krino trusts only the system
roots. If the Supervisor does not return a CA for a workload cluster, Krino
refuses to connect rather than connect unverified.

To avoid storing an SSO password, create a ServiceAccount in the workload
cluster and add it as `kubernetes` instead.

### Container registries (`registry`)

These are for registries that do not come with a cloud integration. Krino
needs pull access only.

| Registry | Credential | Pull-only setup |
|---|---|---|
| Quay / Red Hat Quay | robot account `ORG+NAME` and token | Read on each repository |
| registry.redhat.io | registry service account `12345678\|name` and token | pull-only by design |
| Harbor | robot account `robot$PROJECT+NAME` and secret | "Pull Repository" (plus "List Repository" to scan the registry), with an expiry |
| GHCR | GitHub user and classic PAT | `read:packages` only |
| GitLab | deploy token | `read_registry` only |
| Docker Hub | Docker ID and PAT, or org access token | Read-only |
| Artifactory | user and access token | read-only permission target |

```
krino integrate add registry quay --endpoint quay.io --set username='myorg+krino' \
    --set test_image=quay.io/myorg/app:latest --secret-stdin password
krino integrate check quay      # proves the credential can read test_image
```

Registry integrations are used by `krino scan IMAGE` and
`krino scan --cluster`. They are tried after credentials given on the command
line and before pull secrets, auth files and Docker or Podman logins. ECR,
ACR and Artifact Registry are covered automatically by an `eks`, `aks` or
`gke` integration.

**Scanning a whole registry before anything runs it**: `krino scan
--registry NAME --store DIR` lists the repositories and tags the integration
can see and scans each new digest; `krino admit` refuses or warns about
images that fail, in the cluster. Settings for it (`repositories`, `tags`,
`max_tags`, `provider`, `namespace`, `via`, `anonymous`) and what each
registry lets a read-only credential list are in [admission.md](admission.md).

### AI models (`model`)

Optional. A reader can ask a model your organisation already has about
what a report shows. Krino's own explanation stays as it is, the model
never makes a decision, and nothing is sent unless a command names it. See
[ai-model.md](ai-model.md).

### Source repositories (`github`)

Optional. With the repository an application is built from connected,
Krino can propose library updates to it as a pull request: from the
console, beside a scan, or with
`krino fix-libraries --bundle FILE --repository NAME`.

```
bin/krino integrate add github shop --set repository=acme/shop \
    --set files=requirements.txt,web/package.json --secret token=env:GITHUB_TOKEN
bin/krino integrate grant shop     # what the token should and should not allow
bin/krino integrate check shop     # reads the files named, changes nothing
```

| Setting | What it is |
|---|---|
| `repository` | The repository, as owner/name |
| `files` | The dependency files in it that Krino may change: `requirements.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `build.gradle`, `go.mod` |
| `base_branch` | The branch pull requests are opened against. Default: the repository's default branch |
| `draft` | `true` to open pull requests as drafts |
| `--endpoint` | Only for GitHub Enterprise: its API address. It must be HTTPS, because the token is sent to it |

Use a fine-grained token for that one repository, with Contents and Pull
requests set to read and write and nothing else. Krino reads the files
named, makes a branch of its own and opens a pull request. It never
merges, never pushes to an existing branch and never touches another
file. Protect the default branch so that a pull request needs a review.

## How much of this has been tested

- **Generic Kubernetes and RBAC** were tested against a real `kube-apiserver`
  and etcd (v1.34.1) with RBAC enforced:
  - A ServiceAccount with nothing: NOT READY.
  - After the administrator applied the printed grant: ready, with every
    over-privilege check correctly not held.
  - Bound to cluster-admin: OVER-PRIVILEGED.
  - After revoking the binding: NOT READY again.
  - `--include-rbac`: RBAC read added.
  - `scan --cluster` found the running image by digest, scanned it, and
    `plan` tied the findings to the workload and its Ingress exposure.
  - All of this was run as an unprivileged OS user.
  - Run it yourself with
    `KRINO_APISERVER_ASSETS=DIR go test -tags apiserver ./pkg/integrate/`.
- **EKS, AKS, GKE, Rancher, Nutanix NKE and vSphere** are implemented to each
  vendor's documented (or, for vSphere's `/wcp/login`, observed) request
  shapes. They were tested against local servers that check those requests.
  The EKS signing is also checked against AWS's published SigV4 example. They
  have **not yet been run against live accounts or appliances.** The first
  `krino integrate check` against your platform is the real test. Please
  report anything it gets wrong.
- vSphere's `/wcp/login` is not documented by Broadcom. If it changes, use a
  ServiceAccount (`kubernetes`) instead.
