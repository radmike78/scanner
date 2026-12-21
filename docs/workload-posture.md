# Review a workload before changing it

Open **Project review** as an analyst and choose Kubernetes. Use one authorized, sanitized Linux workload. Remove credentials and sensitive names, paths, labels and arguments first. Keep an inert placeholder if you want to check a setting that would otherwise contain a secret. Never upload model files, tokens, signing keys or Kubernetes Secret objects.

Try this synthetic example as `inference.yaml`. It exercises configuration review only. The placeholder image does not exist.

```yaml
apiVersion: v1
kind: Pod
metadata:
  namespace: example
  name: inference
spec:
  automountServiceAccountToken: false
  containers:
  - name: server
    image: example.invalid/ai/vllm-openai@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    args: ["--host=0.0.0.0", "--trust-remote-code"]
    resources:
      limits:
        memory: 4Gi
        cpu: 2
```

Look under **AI workload** for remote model code trust, the broad listener and missing runtime proof of model identity. The setting could allow repository code to run with the process's rights. A broad listener alone cannot establish public exposure. Expand each item for consequences, action, verification and the guidance source.

For a security context proposal select `server` and request hardening. Compare **Original** with **Proposed**. Dropping capabilities cannot address remote code trust. The loader and network observations should remain. **Validation and recovery** lists warnings that the old template could restore. This only compares matched rule IDs and container names on two local files. No admission, rollout, approval or vulnerability closure is implied.

Expand **Evidence and downloads** for JSON and CSV. Exports retain all findings across filters and include source fingerprints. The JSON proposal includes both patches when available. Patches can contain internal registry paths and security settings. Keep them private and validate the exact source before any separate change review. An authorized exercise should retest required and denied connections, authentication, service startup, inference under load, recovery and the signed model digest. No traffic or test prompt is sent by this review.

## What is checked

* The reader accepts a single JSON or YAML Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job or CronJob up to 256 KiB. Supply names and image declarations for all containers. Set an explicit namespace for change previews. Render templates separately in an approved environment. The reader refuses ambiguous inputs, repeated container names, more than 32 regular, init and ephemeral containers combined, or more than 256 findings.
* Container checks cover namespace sharing, host directories, service account token automount, UID and privilege settings, capabilities, root filesystem, seccomp, AppArmor, SELinux labels, image pins, resource limits and the combination of mounted credentials with potentially writable storage. Effective cluster grants, defaults and enforcement require separate evidence. An image pin establishes neither signature nor support.
* Application indicators include selected anonymous access, debugging and transport settings, password and API key arguments, and literal environment settings with credential-like names. Their effect depends on application code. Values, raw arguments and parser errors are excluded from findings. This is neither exhaustive secret detection nor a live API assessment.
* Selected image basenames and argument tokens identify **possible** model serving, retrieval and tool use. Examples include vLLM, Ollama, Triton, Qdrant, Weaviate and LangGraph. Review covers selected loader flags, pickle-like model paths, writable model directories, request logging, listener scope, tenant separation and tool authorization boundaries. A GPU request alone never identifies an AI workload. Shell commands are never evaluated. Unrecognized options, private images and renamed binaries can leave gaps.
* **High** flags concrete settings that may merit early action. **Review** covers hardening choices and missing context. An empty result establishes no safety claim. The input digest binds only submitted bytes. For measured GPU compatibility, runtime, vulnerability, network and provenance checks use the separate [evidence imports](practice-assessment.md) and approved assessment workflow.

## Trace who can change model storage

A serving container can mount a model read-only while another container can still replace it. For a controlled example, save this synthetic declaration and review it as a second workload.

```yaml
apiVersion: v1
kind: Pod
metadata: {name: shared-model, namespace: example}
spec:
  automountServiceAccountToken: false
  volumes:
  - {name: data, emptyDir: {}}
  initContainers:
  - name: loader
    image: example.invalid/initializer:1
    volumeMounts:
    - {name: data, mountPath: /output, subPath: assets}
  containers:
  - name: serve
    image: example.invalid/vllm-openai:1
    args: ["--model=/weights/model"]
    volumeMounts:
    - {name: data, mountPath: /weights, subPath: assets/model, readOnly: true}
```

Expand **Another container may write to model storage** under **serve**. The loader can request a writable mount of the parent directory before inference starts. This can be intentional. Require an authorized producer and verify the expected model digest at startup. In a copy, change the loader's subpath from `assets` to `scratch`. The overlap warning should disappear. This does not verify that the model was ever loaded, that the loader actually wrote files or that an attacker can change the model.

The comparison uses volume names and literal directory boundaries within one Pod template. It includes init and ephemeral containers and recognizes StatefulSet claim templates. Absolute paths in `--model`, `--model-id`, `--model-path`, `--model-repository`, `MODEL_PATH`, `MODEL_ID` and `MODEL_DIR` select the closest declared mount. Without explicit paths the review looks for mounts at or below `/models`. Unresolved volumes, dynamic path expressions and more than 16 explicit model paths can leave gaps. A read-only claim or CSI volume overrides a missing mount restriction. Storage aliases, symbolic links, filesystem permissions and actual writes require separate evidence.

## Interpret combined observations

| Evidence in the submitted workload | What to verify |
|---|---|
| A projected service account token is mounted | The automatic mounting switch does not cover explicit projections. Check issuer, audience, expiry and actual grants independently. |
| Possible tool use and a mounted or environment credential in the same container | Check whether the tool shares these rights. Constrain operations and require authorization independently of model suggestions. A token on a different sidecar cannot establish this condition. |
| Secret imported through `envFrom`, shared process visibility or bidirectional propagation | Limit each consumer to the required keys and mounts. Test rotation and effective process and storage isolation. |
| Host port, unmasked proc filesystem, or host set on an HTTP or TCP probe or lifecycle hook | Check intended node bindings and process isolation. The probe and hook host restriction targets Kubernetes Baseline v1.34 and later. A port alone cannot establish public reachability. |
| Local media option, or both LoRA support and runtime adapter updating requested | Restrict local file access. Bind approved model adapters to release evidence and check the active set after restart. Flags can vary by server release. |
| All NVIDIA devices requested by environment variable | Compare scheduler assignment with effective device visibility. A declaration does not establish GPU access or device isolation. |

## Review a model change

This synthetic Pod pins its serving image but loads a separate model from a Kubernetes image volume. The volume is read-only. A tag can still resolve to different contents when the Pod is replaced.

```yaml
apiVersion: v1
kind: Pod
metadata: {name: serving, namespace: demo}
spec:
  automountServiceAccountToken: false
  volumes:
  - name: weights
    image: {reference: example.invalid/models/weights:current}
  containers:
  - name: runner
    image: example.invalid/ai/vllm-openai@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    args: ["--model=/weights/current"]
    volumeMounts:
    - {name: weights, mountPath: /weights}
```

1. In **Project review** choose Kubernetes, load the file and filter by **AI workload**. Expand **Model path uses an unpinned image volume**.
2. Preview a serving image digest change for `runner`. Switch to **Proposed**. The model warning remains because the proposed patch only targets the container.
3. In your source copy pin `volumes[].image.reference` separately. Use the repository plus `@sha256:` and the approved OCI artifact digest. For this synthetic example only, use 64 lowercase `b` characters for the digest. Review the copy. The volume warning clears while **Possible model service** still asks for evidence.
4. Before a real change, confirm the cluster and runtime support [image volumes](https://kubernetes.io/docs/concepts/storage/volumes/#image). Check the approved model file separately using [offline model measurement](collection.md#offline-model-measurement). The OCI digest identifies the packaged artifact. It cannot substitute for a measurement of the model file. Retain the reviewed loader, model and tokenizer together for recovery.

For vLLM and selected text inference images, Krino also checks repository-like model and tokenizer arguments for separate revisions. Model, code and tokenizer options should each specify one consistent 40-character lowercase commit ID when supplied. Different repositories may legitimately use different IDs. It handles argument arrays including `vllm serve`. A relative path can resemble a remote identifier. No lookup occurs and no pin authenticates the producer.

The existing inventory report gives separate advice for missing, unsigned, invalid and measured model evidence. In particular, a signed pickle-like object can still run instructions during loading. Keep it inert and request a reviewed data-only artifact. Saved receipts describe a producer's observation. Use independently approved trust inputs to recheck the original envelope and file. Public serving and disabled authentication together prompt a recommendation to restrict access while checking gateway controls. Missing authentication evidence remains unknown.

## Limit what agents and telemetry can access

| Trigger in one container | Recommended correction and check |
|---|---|
| Tool selection or agent indicator combined with privileged mode, an added `SYS_ADMIN` or `ALL` capability, or a host path without a read-only mount | Move tool execution into a separate restricted worker. Enforce allowed actions outside the model. Confirm both permitted and denied actions with disposable data. |
| An absolute `--allowed-local-media-path` overlaps a Secret or projected token mount | Remove the option or isolate the media directory. Read-only credentials can still be read. Test with inert files. The comparison uses literal path boundaries for up to 16 media roots. Links, masked mounts and effective read permissions require separate evidence. |
| `LANGSMITH_TRACING` or `LANGCHAIN_TRACING_V2` set to true or 1 | Disable sensitive traces or redact prompts, outputs and tool data before collection. Check tenant isolation and deletion with dummy requests. A literal HTTP `LANGSMITH_ENDPOINT` or `LANGCHAIN_ENDPOINT` adds a separate transport warning. Verify encryption and certificate checks before export. |

These checks use declared options. They cannot establish that the application honors them, that a tool runs, or that a trace was sent. The review never resolves environment references, opens model files, connects to the configured services or applies the recommended edits. Keep approval and validation separate.

## Guidance and coverage

Krino applies original defensive checks. The [existing catalog](../pkg/report/practice_catalog.go) supplies Pod Security Standards, resource, supply-chain and OWASP guidance references. AI cross-references use the [OWASP 2025 Top 10](https://genai.owasp.org/llm-top-10/), [MITRE ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) and [NIST AI RMF 1.0](https://doi.org/10.6028/NIST.AI.100-1) for review context. The GPU visibility check refers to [NVIDIA Container Toolkit device enumeration](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/docker-specialized.html#gpu-enumeration) and the least privilege principle in NIST SP 800-53 Rev. 5 AC-6. A tool-selection flag cannot establish prompt injection or unrestricted actions. Model behavior, live service configuration, hardware compatibility and formal compliance remain outside static review.

See also [OWASP API2:2023](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/) for authentication and [OWASP A02:2021](https://owasp.org/Top10/2021/A02_2021-Cryptographic_Failures/) for transport protection.

Run `go test ./pkg/report -run 'TestManifestReview|TestModelEvidenceRemediation|TestInferenceAccessEvidence'` for local declaration, inheritance, redaction, evidence and rejection cases.

## Inspect a Pod status export

Use the same Kubernetes review with a sanitized Pod export that includes its status. **Coverage and manual checks** shows field availability across regular, init and ephemeral containers. The budget comparison excludes ephemeral containers. Availability includes unsafe supplied settings and does not indicate compliance. Review the remaining items manually, including applicable platform exceptions, node profiles, admission and any licensed controls.

**Reported pod status** separates supplied observations from declarations. Krino associates each status entry with exactly one container name and type. Only reported running entries contribute initial UID, pullable digest or CPU and memory limit comparisons. A missing field or stopped container remains unknown. The v1.33 ContainerStatus user represents the initial Linux identity. Processes can change permissions later. Limits use Kubernetes quantity semantics. A resize or index-to-platform resolution can legitimately cause differences. Confirm this from a current approved inventory before acting. A proposed change never inherits the original status. The JSON export retains the comparison, while CSV covers declaration findings.

Additional warnings identify conflicting privilege escalation settings, unnamed local security profiles and projected service account tokens with an unspecified audience or a requested lifetime outside 600–3600 seconds. This is a review threshold, not a Kubernetes validity guarantee. Audience names, tokens, paths, UID values and private image identifiers are excluded from the result. Submitted evidence cannot attest to the live caller's rights or the actual runtime.

For running Linux containers, **Reported pod status** also compares the initial
primary and supplemental groups with the requested groups and file-system group.
The container's primary group takes precedence over the Pod default. Extra
groups can result from image membership. Only an explicit `Strict` policy and
complete observations can yield a group match. Check actual file access before
changing permissions.

The mount comparison uses volume names and exact paths without including private
paths in the status report. Explicitly writable mounts or disabled recursive
protection where requested require review. An omitted read-only flag remains
unknown. Confirm actual access and nested mount protection on the node.
