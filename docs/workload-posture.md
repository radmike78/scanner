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

## Guidance and coverage

Krino applies original defensive checks. The [existing catalog](../pkg/report/practice_catalog.go) supplies Pod Security Standards, resource, supply-chain and OWASP guidance references. AI cross-references use the [OWASP 2025 Top 10](https://genai.owasp.org/llm-top-10/), [MITRE ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) and [NIST AI RMF 1.0](https://doi.org/10.6028/NIST.AI.100-1) for review context. A tool-selection flag cannot establish prompt injection or unrestricted actions. Model behavior, live service configuration, hardware compatibility and formal compliance remain outside static review.

Run `go test ./pkg/report -run TestManifestReview` for local declaration, inheritance, redaction and rejection cases.
