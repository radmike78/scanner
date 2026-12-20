# Review exported Kubernetes inventories

Open **My assessments → Kubernetes** as the local analyst. Give the export a short cluster alias such as `test-west`. Select a sanitized JSON file, confirm you may share it with the local processor and choose **Review inventory**. Compare up to eight aliases in the same view. Reusing an alias replaces its view. Leaving Kubernetes or clearing the inventories discards the results. No cluster credential, registry pull, deployment, new scan or persistent association is involved.

## Prepare the input

Use existing read-only Kubernetes API output from one authorized cluster per file. Keep private keys, credentials, environment data, commands, sensitive annotations and secret-bearing object fields out of the export. The complete selected file is sent to the local service for in-memory processing. This view returns only a limited projection. Do not submit kubeconfigs or Secret objects.

Use a v1 Pod, PodList, or List with one or more Pods. A mixed List can include v1 Namespace and Node objects, apps/v1 Deployments, StatefulSets, DaemonSets and ReplicaSets, and batch/v1 Jobs and CronJobs. Keep each mixed item's API version and kind. Exclude unrelated kinds. Split large exports by namespace or application. Each file is limited to 1 MiB, 2,048 objects, 256 KiB per item and 1,024 containers.

- Preserve each Pod's namespace, name and UID, its named regular, init and ephemeral containers and image references, and their corresponding status lists. Pod phase, deletion timestamp and container state distinguish running from waiting, completed and unknown.
- Preserve controller references and controller UIDs to follow ownership. A Pod can resolve through a ReplicaSet to a Deployment or through a Job to a CronJob. Each step requires matching version, kind, name, UID and namespace. Missing links stop resolution. Pod labels alone cannot prove ownership.
- Where already authorized, include matching Node names, UIDs and status.nodeInfo operatingSystem and architecture alongside the Pod nodeName. Missing platform information stays unknown. There is no requirement to add permissions or submit a Node.

Use the namespace and cluster filters to narrow the list. Search by controller, Pod, container, repository or runtime digest. Expand a row for exact values, report history and the source fingerprint. Multiple running containers may share one immutable digest.

## Understand the comparison

Only a running container with a repository-qualified SHA-256 in status.imageID can reference a saved registry report. Bare runtime or configuration IDs, tags, controller templates and Pod spec pins do not establish a running manifest. The declared repository must agree with the status. A different declared digest requires an explicit index-to-platform relationship in the registry record.

The service replays local tenant evidence under the same authorization and limits as the registry view. It uses current, unexpired registry links and checks repository, digest, platform when supplied, snapshot and profile. A link is a reference to the existing report. Unknown node platforms remain unconfirmed. Synthetic and partial observations retain their labels. A report older than 24 hours or past its approval is labeled historical. Clicking a report rechecks access. A vanished link, a waiting Pod or a missing report cannot demonstrate remediation. These unsigned exports never change signed workload context, risk prioritization or approval authority.

## Local interface

Authenticated analysts can submit JSON to `POST /local/kube-inventory` with the standard local intent, origin and session protections. Include a DNS-label `cluster`, standard base64 `data`, lowercase hex `sha256` over the exact uploaded bytes and `authorized` set to true. The response contains redacted `rows`, an aligned array of `matches` containing registry link IDs, and `reports` keyed by link ID. The `reviewed` timestamp describes local processing. It cannot establish when the cluster was observed. The supplied fingerprint detects input substitution during transfer and does not authenticate the original exporter.

Run `go test ./pkg/kube ./cmd/krino-local` for input, access and provenance regressions. The Chromium evaluation suite compares two synthetic PodList exports through the actual local API, checks mobile layout and verifies that navigation clears the results. These tests provide no live cluster or independent security qualification.
