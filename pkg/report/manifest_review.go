package report

import (
	"crypto/sha256"
	stdjson "encoding/json"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/radmike78/scanner/pkg/kube"
)

// ManifestReview describes supplied declarations only. It cannot contribute
// an identity, observation or passing result to a signed workload assessment.
type ManifestReview struct {
	PodStatus  *PodComparison     `json:"pod_status,omitempty"`
	Kind       string             `json:"kind"`
	Name       string             `json:"name"`
	Namespace  string             `json:"namespace"`
	SHA256     string             `json:"sha256"`
	Containers int                `json:"containers"`
	Coverage   []ManifestCoverage `json:"coverage"`
	AI         bool               `json:"ai"`
	Findings   []ManifestFinding  `json:"findings"`
}

type ManifestFinding struct {
	ID        string `json:"id"`
	Scope     string `json:"scope"`
	Category  string `json:"category"`
	Priority  string `json:"priority"`
	Title     string `json:"title"`
	Why       string `json:"why"`
	Action    string `json:"action"`
	Verify    string `json:"verify"`
	Reference string `json:"reference"`
}

type manifestSecurity struct {
	Group       *int64  `json:"runAsGroup"`
	FSGroup     *int64  `json:"fsGroup"`
	Groups      []int64 `json:"supplementalGroups"`
	GroupPolicy string  `json:"supplementalGroupsPolicy"`
	ProcMount   string  `json:"procMount"`
	User        *int64  `json:"runAsUser"`
	NonRoot     *bool   `json:"runAsNonRoot"`
	Seccomp     struct {
		Type  string `json:"type"`
		Local string `json:"localhostProfile"`
	} `json:"seccompProfile"`
	AppArmor struct {
		Type  string `json:"type"`
		Local string `json:"localhostProfile"`
	} `json:"appArmorProfile"`
	SELinux struct {
		User string `json:"user"`
		Role string `json:"role"`
		Type string `json:"type"`
	} `json:"seLinuxOptions"`
	Privileged bool  `json:"privileged"`
	Escalation *bool `json:"allowPrivilegeEscalation"`
	ReadOnly   *bool `json:"readOnlyRootFilesystem"`
	Caps       struct {
		Drop []string `json:"drop"`
		Add  []string `json:"add"`
	} `json:"capabilities"`
}

type manifestMount struct {
	Recursive   string `json:"recursiveReadOnly"`
	Name        string `json:"name"`
	Path        string `json:"mountPath"`
	ReadOnly    bool   `json:"readOnly"`
	SubPath     string `json:"subPath"`
	SubPathExpr string `json:"subPathExpr"`
	Propagation string `json:"mountPropagation"`
}

type manifestHandler struct {
	HTTP struct {
		Host string `json:"host"`
	} `json:"httpGet"`
	TCP struct {
		Host string `json:"host"`
	} `json:"tcpSocket"`
}

type manifestContainer struct {
	Ports []struct {
		Host int `json:"hostPort"`
	} `json:"ports"`
	Ready     manifestHandler `json:"readinessProbe"`
	Live      manifestHandler `json:"livenessProbe"`
	Startup   manifestHandler `json:"startupProbe"`
	Lifecycle struct {
		Start manifestHandler `json:"postStart"`
		Stop  manifestHandler `json:"preStop"`
	} `json:"lifecycle"`
	EnvFrom []struct {
		Secret *struct{} `json:"secretRef"`
	} `json:"envFrom"`
	Name      string           `json:"name"`
	Image     string           `json:"image"`
	Command   []string         `json:"command"`
	Args      []string         `json:"args"`
	Security  manifestSecurity `json:"securityContext"`
	Resources struct {
		Limits   map[string]any `json:"limits"`
		Requests map[string]any `json:"requests"`
	} `json:"resources"`
	Env []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		From  *struct {
			Secret *struct{} `json:"secretKeyRef"`
		} `json:"valueFrom"`
	} `json:"env"`
	Mounts []manifestMount `json:"volumeMounts"`
}

type manifestPod struct {
	OS struct {
		Name string `json:"name"`
	} `json:"os"`
	Security        manifestSecurity    `json:"securityContext"`
	HostIPC         bool                `json:"hostIPC"`
	HostPID         bool                `json:"hostPID"`
	SharedProcesses bool                `json:"shareProcessNamespace"`
	HostNetwork     bool                `json:"hostNetwork"`
	Token           *bool               `json:"automountServiceAccountToken"`
	Containers      []manifestContainer `json:"containers"`
	Init            []manifestContainer `json:"initContainers"`
	Ephemeral       []manifestContainer `json:"ephemeralContainers"`
	Volumes         []struct {
		Name  string `json:"name"`
		Image *struct {
			Reference string `json:"reference"`
		} `json:"image"`
		CSI *struct {
			ReadOnly bool `json:"readOnly"`
		} `json:"csi"`
		Claim *struct {
			ReadOnly bool `json:"readOnly"`
		} `json:"persistentVolumeClaim"`
		HostPath       *struct{} `json:"hostPath"`
		Secret         *struct{} `json:"secret"`
		ReadOnlyConfig *struct{} `json:"configMap"`
		Projected      *struct {
			Sources []struct {
				Secret *struct{} `json:"secret"`
				Token  *struct {
					Audience   string `json:"audience"`
					Expiration *int64 `json:"expirationSeconds"`
				} `json:"serviceAccountToken"`
			} `json:"sources"`
		} `json:"projected"`
	} `json:"volumes"`
}

var (
	invalidManifest = errors.New("expected one supported Linux workload with named containers and images")
	workloadLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ReviewWorkload never reads a referenced image, secret, volume or URL.
// The response is a positive projection of safe names and fixed advice.
// Parser errors can contain manifest fragments and must never be forwarded.
func ReviewWorkload(raw []byte) (*ManifestReview, error) {
	object, err := kube.Manifest(raw)
	if err != nil {
		return nil, invalidManifest
	}
	spec, err := kube.PodTemplate(object)
	if err != nil {
		return nil, invalidManifest
	}
	encoded, err := stdjson.Marshal(spec)
	var p manifestPod
	if err != nil || json.Unmarshal(encoded, &p) != nil || p.OS.Name != "" && p.OS.Name != "linux" || len(p.Containers) == 0 {
		return nil, invalidManifest
	}
	meta, _ := object["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	name, _ := meta["name"].(string)
	kind, _ := object["kind"].(string)
	if len(name) > 253 || ns != "" && !workloadLabel.MatchString(ns) || meta["namespace"] != nil && ns == "" {
		return nil, invalidManifest
	}
	for label := range strings.SplitSeq(name, ".") {
		if !workloadLabel.MatchString(label) {
			return nil, invalidManifest
		}
	}
	out := &ManifestReview{Findings: []ManifestFinding{}, Kind: kind, Name: name, Namespace: ns, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Containers: len(p.Containers) + len(p.Init) + len(p.Ephemeral)}
	if out.Containers > 32 {
		return nil, invalidManifest
	}
	add := out.at("Workload")
	if p.HostIPC || p.HostPID || p.HostNetwork {
		add("host-namespace", "Container", "high", "Host namespace requested", "Sharing a node namespace weakens isolation from other services.", "Use private network, process and IPC namespaces.", "Recheck admitted settings and test service discovery.", "pss")
	}
	if p.Token == nil || *p.Token {
		add("token", "Container", "review", "API token automount is not disabled", "The effective token mount depends on the service account and admission. A token could expose the account's permissions.", "Disable automount if unused. Otherwise limit permissions and token audience.", "Check actual token mounts and the effective RBAC grants.", "kube")
	}
	if p.SharedProcesses {
		add("shared-processes", "Container", "review", "Containers share process visibility", "A process may see another container's arguments or environment when permissions allow.", "Disable process sharing unless needed for supervision. Keep credentials out of arguments.", "Check effective process visibility with isolated test identities.", "kube")
	}
	tokenReview := map[string]bool{}
	volumes := map[string]string{}
	for _, v := range p.Volumes {
		if _, ok := volumes[v.Name]; ok || !workloadLabel.MatchString(v.Name) {
			return nil, invalidManifest
		}
		kind := "storage"
		switch {
		case v.HostPath != nil:
			kind = "host"
		case v.Secret != nil:
			kind = "secret"
		case v.ReadOnlyConfig != nil || v.Claim != nil && v.Claim.ReadOnly || v.CSI != nil && v.CSI.ReadOnly:
			kind = "config"
		case v.Projected != nil:
			kind = "config"
			for _, s := range v.Projected.Sources {
				if s.Token != nil {
					kind = "token"
					ttl := s.Token.Expiration
					if strings.TrimSpace(s.Token.Audience) == "" || ttl != nil && (*ttl < 600 || *ttl > 3600) {
						tokenReview[v.Name] = true
					}
					continue
				}
				if kind != "token" && s.Secret != nil {
					kind = "secret"
				}
			}
		case v.Image != nil:
			// Kubernetes image volumes are mounted read-only, even if
			// volumeMounts[].readOnly is absent. Pins do not imply trust.
			kind = "image"
			if !immutableArtifact(v.Image.Reference) {
				kind = "mutable-image"
			}
		}
		volumes[v.Name] = kind
	}
	groups := [][]manifestContainer{p.Containers, p.Init, p.Ephemeral}
	storage := manifestStorage{types: volumes, tokenReview: tokenReview, writers: map[string][]volumeWriter{}}
	storage.index(groups, object)
	seen := map[string]bool{}
	for i, group := range groups {
		for _, c := range group {
			if seen[c.Name] || !workloadLabel.MatchString(c.Name) || !label(c.Image) {
				return nil, invalidManifest
			}
			seen[c.Name] = true
			out.container(c, p.Security, storage, i == 2)
		}
	}
	out.Coverage = manifestCoverage(groups, p.Security)
	if kind == "Pod" && object["status"] != nil {
		out.PodStatus, err = comparePodStatus(object["status"], p)
		if err != nil {
			return nil, invalidManifest
		}
	}
	// Keep urgent exposures first and declarations in input order within
	// each priority. Ambiguous or excessive output fails as one unit.
	if len(out.Findings) > 256 {
		return nil, invalidManifest
	}
	slices.SortStableFunc(out.Findings, func(a, b ManifestFinding) int { return strings.Compare(a.Priority, b.Priority) })
	return out, nil
}

type addManifestIssue func(id, category, priority, title, why, action, verify, ref string)

func (r *ManifestReview) at(scope string) addManifestIssue {
	return func(id, category, priority, title, why, action, verify, ref string) {
		if g, ok := guidance[ref]; ok {
			ref = g.Publisher + " · " + g.Reference
		}
		r.Findings = append(r.Findings, ManifestFinding{id, scope, category, priority, title, why, action, verify, ref})
	}
}

func (r *ManifestReview) container(c manifestContainer, pod manifestSecurity, storage manifestStorage, ephemeral bool) {
	add := r.at(c.Name)
	s := c.Security
	var d WorkloadReview
	if s.Privileged {
		d.Privileges = "privileged"
	}
	d.AddedCapabilities = s.Caps.Add
	profile := s.Seccomp
	if profile.Type == "" {
		profile = pod.Seccomp
	}
	armor := s.AppArmor
	if armor.Type == "" {
		armor = pod.AppArmor
	}
	if profile.Type == "Localhost" && strings.TrimSpace(profile.Local) == "" || armor.Type == "Localhost" && strings.TrimSpace(armor.Local) == "" {
		add("local-profile", "Container", "review", "Local security profile lacks a name", "A Localhost selection without a named profile may block admission or leave the intended restrictions unclear.", "Choose a named profile available on every target node or use a tested RuntimeDefault.", "Confirm admission and the profile applied on each eligible node.", "Kubernetes PSS v1.34 · NIST SP 800-53 Rev. 5 CM-6")
	}
	if s.Escalation != nil && !*s.Escalation && (s.Privileged || slices.Contains(s.Caps.Add, "SYS_ADMIN") || slices.Contains(s.Caps.Add, "ALL")) {
		add("privilege-conflict", "Container", "high", "Privilege settings conflict", "Privileged mode or the administrative capability defeats the requested restriction on privilege gains when admitted.", "Remove privileged mode and administrative capabilities before relying on allowPrivilegeEscalation being false.", "Verify effective capabilities and NoNewPrivs for this process after admission.", "Kubernetes v1.34 · Linux SecurityContext · NIST SP 800-53 Rev. 5 AC-6")
	}
	seccomp := profile.Type
	switch seccomp {
	case "Unconfined":
		d.Seccomp = "unconfined"
	case "RuntimeDefault", "Localhost":
	default:
		add("filter", "Container", "review", "No recognized system call filter declared", "Node defaults may vary.", "Set a tested RuntimeDefault or Localhost seccomp profile.", "Check the effective profile and startup on each target node.", "pss")
	}
	if armor.Type == "Unconfined" {
		add("apparmor", "Container", "high", "AppArmor confinement disabled", "On a supporting node, this removes a layer of process isolation.", "Use a compatible RuntimeDefault or Localhost profile.", "Test file access and check the loaded profile.", "pss")
	}
	for _, sc := range []manifestSecurity{pod, s} {
		if sc.SELinux.Role != "" || sc.SELinux.User != "" || !slices.Contains([]string{"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"}, sc.SELinux.Type) {
			add("selinux-label", "Container", "review", "Custom SELinux label", "A custom label can alter mandatory access restrictions. The host enforcement mode is unknown.", "Use the platform default unless a reviewed workload label is required.", "Check the effective label and validate volume access.", "pss")
			break
		}
	}
	if s.User == nil {
		s.User = pod.User
	}
	if s.NonRoot == nil {
		s.NonRoot = pod.NonRoot
	}
	if s.User != nil && *s.User == 0 {
		add("uid-zero", "Container", "high", "Root user requested", "If admitted, a root process may modify files ordinary users cannot.", "Use a dedicated nonzero UID and require runAsNonRoot.", "Test mounted volumes and inspect the running identity.", "pss")
	} else if s.NonRoot == nil || !*s.NonRoot {
		add("non-root", "Container", "review", "Non-root execution is not required", "A change in the image user or override could allow a root process.", "Set runAsNonRoot to true.", "Confirm the effective UID and check write permissions.", "pss")
	}
	if s.Escalation == nil || *s.Escalation {
		add("escalation", "Container", "review", "Privilege gains are not explicitly blocked", "A helper process may gain additional permissions.", "Set allowPrivilegeEscalation to false and remove privileged execution.", "Check dependent helpers and the actual process restrictions.", "pss")
	}
	if !slices.Contains(s.Caps.Drop, "ALL") {
		add("drop", "Container", "review", "Default Linux capabilities may remain", "Unneeded kernel permissions can increase the impact of compromise.", "Drop ALL and explicitly add only necessary permissions.", "Confirm effective capabilities and startup.", "pss")
	}
	if s.ReadOnly == nil || !*s.ReadOnly {
		add("root-write", "Container", "review", "Read-only root filesystem is not required", "An application could change its own files.", "Enable readOnlyRootFilesystem and allocate dedicated scratch paths.", "Test logs, temporary files and caches.", "docker")
	}
	if !immutableArtifact(c.Image) {
		add("image-pin", "Container", "review", "No immutable SHA-256 image pin", "A later pull may resolve to different software.", "Pin an approved digest after verifying the signature and build evidence.", "Check the running image digest separately. A pin does not prove trust.", "slsa")
	}
	if !ephemeral {
		cpu, _ := positiveRequest(scalarQuantity(c.Resources.Limits["cpu"]))
		memory, _ := positiveRequest(scalarQuantity(c.Resources.Limits["memory"]))
		if !cpu || !memory {
			add("limits", "Container", "review", "CPU and memory limits need review", "At least one limit is absent or unrecognized. A traffic spike may crowd out other work unless a separate budget applies.", "Size limits and requests from observed load. Include model startup where applicable.", "Check effective limits after admission and test peak load.", "resource")
		}
	}
	access := storage.permissions(c, add)
	d.SecretMount = access.mountedCredential
	if access.writable {
		d.Storage = "read-write"
	}
	c.podRestrictions(add)
	for _, g := range safeguards(d) {
		// Omit Observed because it may contain an untrusted capability list.
		why := g.Risk
		if g.Rule == "secret-storage" {
			why = "The template combines a secret or projected token with a potentially writable volume. If copied, sensitive data may outlive rotation."
		}
		add(g.Rule, "Container", "high", g.Title, why, g.Action, g.Verify, g.Source.Publisher+" · "+g.Source.Reference)
	}
	r.application(c, storage, access)
}

var secretVariable = regexp.MustCompile(`(^|_)(PASS(WORD|WD)?|API_?KEY|TOKEN|PRIVATE_KEY|SECRET|CREDENTIALS?)$`)

// Only compare fixed tokens. Do not evaluate shell syntax, environment
// references or templates. Image basenames trigger review, never trust.
func (r *ManifestReview) application(c manifestContainer, storage manifestStorage, access containerAccess) {
	add := r.at(c.Name)
	image, _, _ := strings.Cut(c.Image, "@")
	image, _, _ = strings.Cut(image[strings.LastIndex(image, "/")+1:], ":")
	var ai, vector, tools, remote bool
	var modelFlags modelOptions
	var trace traceOptions
	hub := image == "vllm-openai" || image == "text-generation-inference" || image == "text-embeddings-inference"
	var authOff, insecure, plain, debug, listener, logs, allDevices bool
	switch image {
	case "vllm-openai", "ollama", "tritonserver", "text-generation-inference", "text-embeddings-inference", "open-webui", "torchserve", "tensorflow-serving":
		ai = true
	case "qdrant", "weaviate", "milvus", "chroma":
		vector = true
	case "langgraph-api", "langgraph-server":
		tools = true
	}
	argv := slices.Concat(c.Command, c.Args)
	for i, arg := range argv {
		flag, v, eq := strings.Cut(arg, "=")
		if !eq && i+1 < len(argv) {
			v = argv[i+1]
		}
		switch flag {
		case "vllm", "ollama", "tritonserver", "vllm.entrypoints.openai.api_server":
			ai = true
			if flag == "vllm" || flag == "vllm.entrypoints.openai.api_server" {
				hub = true
				if v == "serve" && i+2 < len(argv) {
					modelFlags.model(argv[i+2])
				}
			}
		case "--allowed-local-media-path":
			modelFlags.media(v)
		case "--revision":
			modelFlags.revision.record(v)
		case "--code-revision":
			modelFlags.code.record(v)
		case "--tokenizer":
			modelFlags.tokenizerRepository = modelFlags.tokenizerRepository || hubModel.MatchString(v)
		case "--tokenizer-revision":
			modelFlags.tokenizer.record(v)
		case "--enable-lora":
			modelFlags.lora = modelFlags.lora || !eq || strings.EqualFold(v, "true")
		case "--trust-remote-code":
			remote = remote || !eq || v == "true"
		case "--enable-auto-tool-choice":
			tools = tools || !eq || v == "true"
		case "--host", "--address":
			listener = listener || v == "0.0.0.0" || v == "::"
		case "--api-key", "--password":
			plain = plain || v != "" && !strings.HasPrefix(v, "$(") && (eq || !strings.HasPrefix(v, "--"))
		case "--model", "--model-id", "--model-path", "--model-repository":
			modelFlags.model(v)
		case "--enable-log-requests":
			logs = logs || !eq || v == "true"
		}
	}
	for _, e := range c.Env {
		if e.Value == "" || e.From != nil {
			continue
		}
		key := strings.ToUpper(e.Name)
		v := strings.ToLower(e.Value)
		on, off := v == "true" || v == "1", v == "false" || v == "0"
		trace.observe(e.Name, v, on)
		switch key {
		case "NVIDIA_VISIBLE_DEVICES":
			allDevices = allDevices || v == "all"
		case "VLLM_ALLOW_RUNTIME_LORA_UPDATING":
			modelFlags.mutable = modelFlags.mutable || on
		case "MODEL_PATH", "MODEL_ID", "MODEL_DIR":
			modelFlags.model(e.Value)
		case "WEBUI_AUTH", "REQUIRE_AUTH":
			authOff = authOff || off
		case "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "ALLOW_ANONYMOUS":
			authOff = authOff || on
		case "NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY":
			insecure = insecure || v == "0"
		case "FLASK_DEBUG", "DJANGO_DEBUG", "DEBUG":
			debug = debug || on
		case "OLLAMA_HOST":
			listener = listener || strings.HasPrefix(v, "0.0.0.0:") || strings.HasPrefix(v, "[::]:")
		}
		plain = plain || secretVariable.MatchString(key) && !strings.HasPrefix(e.Value, "$(")
	}
	if authOff {
		add("auth", "Application", "high", "An access setting suggests anonymous use", "If honored, requests may bypass application sign-in. External reachability and gateway controls are unknown.", "Require authentication and per-resource authorization, including behind a proxy.", "Check each access path with authorized and unauthorized test identities.", "owasp")
	}
	if plain {
		add("literal", "Application", "high", "A credential may be embedded in the workload", "Anyone with permission to read the specification may see the value.", "Replace literal credentials with scoped Secret references. Rotate any exposed values.", "Check sanitized configuration and test rotation without printing secrets.", "kube")
	}
	if insecure {
		add("tls", "Application", "high", "Certificate checks may be disabled", "If the client honors this setting it may accept an impostor server.", "Restore certificate checks and install only approved trust anchors.", "Confirm that connections to a test service with an untrusted certificate fail.", "owasp")
	}
	if debug {
		add("debug", "Application", "review", "Debug option enabled", "Detailed error pages may expose application data if the framework uses this variable.", "Disable debugging outside isolated development.", "Verify redacted errors and restricted access to logs.", "owasp")
	}
	if gpuDeclared(c.Resources.Limits) || gpuDeclared(c.Resources.Requests) {
		add("accelerator", "Container", "review", "GPU allocation requested", "A request cannot establish device isolation, memory limits or driver compatibility.", "Bound device sharing and per-tenant capacity.", "Compare the loaded runtime with an authorized accelerator inventory and test resource limits.", "resource")
	}
	if allDevices {
		add("gpu-visibility", "Container", "review", "All NVIDIA devices requested", "If the runtime honors this variable, the process may see more devices than intended. Scheduling and effective device access remain unknown.", "Delegate device selection to the approved device plugin and remove unrestricted overrides.", "Compare assigned and visible device identifiers in an isolated test job. Check tenant boundaries.", "NVIDIA Container Toolkit · GPU enumeration · NIST SP 800-53 Rev. 5 AC-6")
	}
	ai = ai || modelFlags.localMedia || modelFlags.lora || modelFlags.mutable
	trace.findings(add)
	if !ai && !vector && !tools && !remote && !modelFlags.pickle && !trace.enabled {
		return
	}
	r.AI = true
	if vector {
		add("vector", "AI", "review", "Possible retrieval data store", "If collections are shared, queries could return another tenant's information.", "Separate access by tenant and enforce permissions at retrieval time.", "Use synthetic documents to test denied cross-tenant reads and deletion.", "OWASP LLM08:2025 · Vector and Embedding Weaknesses")
	}
	if tools {
		add("tools", "AI", "review", "Agent or tool selection indicated", "Untrusted input could influence a suggested action. Execution rights are unknown.", "Limit callable tools and require separate authorization for consequential actions.", "Verify that a disposable denied action stays blocked regardless of model output.", "OWASP LLM01 and LLM06:2025 · MITRE ATLAS AML.T0051")
	}
	if remote {
		add("loader", "AI", "high", "Remote model code trust requested", "The loader may run repository code with the service's permissions.", "Disable remote code trust. Use a reviewed local loader and pin the artifact digest.", "Verify provenance and check that the signed model loads without network access.", "OWASP LLM03:2025 · Supply Chain")
	}
	if modelFlags.pickle {
		add("serialization", "AI", "high", "Model option references a pickle-like file", "If a loader deserializes an untrusted object, instructions may run under the workload identity.", "Keep the file inert. Require approved provenance and a reviewed data-only format.", "Verify the digest, signature, format and loader policy before any load.", "OWASP LLM03:2025 · Supply Chain")
	}
	modelWrite, shared := storage.modelAccess(c, &modelFlags)
	modelFlags.boundaries(add, c, storage, hub, tools)
	modelFlags.findings(add, tools, access, shared)
	if modelWrite {
		add("model-storage", "AI", "review", "Model directory not mounted read-only", "A process with write permission could replace the files used on restart.", "Mount approved models read-only and separate generated caches.", "Check the mounted digest before startup and after restart.", "OWASP LLM03:2025 · Supply Chain")
	}
	if logs {
		add("requests", "AI", "review", "Request logging option enabled", "Request details may include private inputs.", "Disable raw input logging and keep redacted audit events.", "Use dummy data to confirm logs and traces omit private content.", "OWASP LLM02:2025 · Sensitive Information Disclosure")
	}
	if listener {
		add("listener", "AI", "review", "Broad listener configured", "The service may accept requests on multiple interfaces. This does not establish public access.", "Require authenticated, encrypted access and restrict allowed clients with network policy.", "Check routes, direct pod access, network enforcement and request quotas in staging.", "OWASP LLM10:2025 · Unbounded Consumption")
	}
	if ai {
		add("model-trust", "AI", "review", "Possible model service", "The workload specification alone cannot establish what model is loaded or who can use it.", "Bind the model digest to approved provenance and restrict inference access.", "Compare the loaded digest with signed model evidence. Test access, quotas and output handling separately.", "NIST AI RMF 1.0 · MEASURE · OWASP LLM03:2025")
	}
}

func scalarQuantity(value any) string {
	switch q := value.(type) {
	case float64:
		return fmt.Sprint(q)
	case string:
		return q
	default:
		return ""
	}
}

func gpuDeclared(resources map[string]any) bool {
	for _, key := range []string{"nvidia.com/gpu", "amd.com/gpu"} {
		if positive, _ := positiveRequest(scalarQuantity(resources[key])); positive {
			return true
		}
	}
	return false
}
