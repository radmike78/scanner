package report

import (
	"path"
	"strings"
)

// PSS screens only these declared fields. Do not infer runtime reachability,
// access to host resources, or compliance with an admission profile.
func (c manifestContainer) podRestrictions(add addManifestIssue) {
	if c.Security.ProcMount == "Unmasked" {
		add("proc-mount", "Container", "high", "Process filesystem masking disabled", "If admitted, the process may see kernel information normally hidden by the container runtime.", "Use the default procMount unless a reviewed isolated workload requires an exception.", "Inspect the effective mounts and retest required system metrics.", "pss")
	}
	for _, p := range c.Ports {
		if p.Host > 0 {
			add("host-port", "Container", "review", "Port requested on the node", "A node port binding may introduce an additional path to this container. Interfaces, firewall rules and public reachability are unknown.", "Use a scoped Service instead of a host port where possible.", "Check admitted bindings and allowed client paths in staging.", "pss")
			break
		}
	}
	for _, h := range []manifestHandler{c.Ready, c.Live, c.Startup, c.Lifecycle.Start, c.Lifecycle.Stop} {
		if h.HTTP.Host != "" || h.TCP.Host != "" {
			add("probe-host", "Container", "review", "Probe or lifecycle hook specifies a host", "A check could contact a different destination and misrepresent the health of this workload.", "On Kubernetes 1.34 and later, leave HTTP and TCP host fields unset for the Baseline policy.", "Verify the selected port and that a stopped disposable application fails readiness.", "pss")
			break
		}
	}
}

type volumeWriter struct {
	container string
	subPath   string
}
type manifestStorage struct {
	tokenReview map[string]bool
	types       map[string]string
	writers     map[string][]volumeWriter
}

func (m manifestStorage) index(groups [][]manifestContainer, object map[string]any) {
	// A StatefulSet may mount a generated claim without repeating it in volumes.
	if object["kind"] == "StatefulSet" {
		spec, _ := object["spec"].(map[string]any)
		claims, _ := spec["volumeClaimTemplates"].([]any)
		for _, raw := range claims {
			claim, _ := raw.(map[string]any)
			meta, _ := claim["metadata"].(map[string]any)
			name, _ := meta["name"].(string)
			if workloadLabel.MatchString(name) {
				m.types[name] = "storage"
			}
		}
	}
	for _, group := range groups {
		for _, c := range group {
			for _, v := range c.Mounts {
				if !v.ReadOnly && (m.types[v.Name] == "storage" || m.types[v.Name] == "host") {
					subPath := ""
					if v.SubPathExpr == "" {
						subPath = path.Clean("/" + v.SubPath)
					}
					m.writers[v.Name] = append(m.writers[v.Name], volumeWriter{c.Name, subPath})
				}
			}
		}
	}
}

type containerAccess struct {
	mountedCredential bool
	writable          bool
	token             bool
	secretEnv         bool
}

func (m manifestStorage) permissions(c manifestContainer, add addManifestIssue) containerAccess {
	var a containerAccess
	var host, propagation, mutableImage, reviewToken bool
	for _, v := range c.Mounts {
		propagation = propagation || v.Propagation == "Bidirectional"
		switch m.types[v.Name] {
		case "host":
			host = true
		case "mutable-image":
			mutableImage = true
		case "token":
			reviewToken = reviewToken || m.tokenReview[v.Name]
			a.token = true
			a.mountedCredential = true
		case "secret":
			a.mountedCredential = true
		case "storage":
			a.writable = a.writable || !v.ReadOnly
		}
	}
	if mutableImage {
		add("volume-pin", "Container", "review", "Mounted artifact lacks a SHA-256 pin", "A later pod may receive different files even when the application image stays pinned.", "Set volumes[].image.reference to the approved repository and @sha256 digest. Keep the last reviewed digest for rollback.", "Confirm node support for image volumes. Verify each mounted artifact and its signature in staging after recreation.", "Kubernetes v1.33 · Image volumes · NIST SP 800-53 Rev. 5 SI-7")
	}
	if host {
		add("host-path", "Container", "high", "Node directory mounted", "Depending on its permissions the process could read or change node data.", "Replace hostPath with dedicated workload storage.", "Inspect effective mounts and test persistence in isolation.", "pss")
	}
	if propagation {
		add("propagation", "Container", "high", "Mount changes can propagate to the node", "A bidirectional mount can expose changes to the host or other consumers of the mount.", "Remove bidirectional propagation unless required by a separately reviewed storage component.", "Check mount propagation at runtime and exercise storage attachment and removal.", "kube")
	}
	if reviewToken {
		add("token-scope", "Container", "review", "Check the projected token audience and lifetime", "A missing audience normally selects the API server. A custom lifetime outside ten to sixty minutes needs review. A stolen token may remain usable for longer than intended.", "Use the receiving service’s explicit audience and the shortest supported rotation period.", "Confirm issuer, intended recipient, expiry and renewal without writing tokens to the report.", "Kubernetes v1.34 · ServiceAccountTokenProjection · NIST SP 800-53 Rev. 5 IA-5")
	}
	if a.token {
		add("projected-token", "Container", "review", "Explicit service account token projected", "A projected token can be mounted even with automatic mounting disabled. Its audience and effective permissions require separate evidence.", "Project a token only into the container that needs it. Restrict its audience, expiry and RBAC grants.", "Check the admitted volume, effective permissions and rotation with a disposable identity.", "kube")
	}
	for _, e := range c.Env {
		if e.From != nil && e.From.Secret != nil {
			a.secretEnv = true
		}
	}
	for _, e := range c.EnvFrom {
		if e.Secret != nil {
			a.secretEnv = true
			add("secret-env-all", "Application", "review", "All keys from a Secret requested", "Unneeded values may reach application processes and diagnostics. Environment values can persist after rotation.", "Select only required keys or mount a narrowly scoped, read-only credential volume.", "Exercise rotation in staging and check that logs and error reports omit test credentials.", "kube")
			break
		}
	}
	return a
}

type modelOptions struct {
	localMedia, lora, mutable, incomplete bool
	paths                                 []string
	mediaPaths                            []string
	repository, pickle, mutableImage      bool
	tokenizerRepository                   bool
	revision, code, tokenizer             modelRevision
}

func (m *modelOptions) path(arg string) {
	if strings.Contains(arg, "$") {
		m.incomplete = true
		return
	}
	if strings.HasPrefix(arg, "/") {
		if len(m.paths) >= 16 {
			m.incomplete = true
			return
		}
		m.paths = append(m.paths, path.Clean(arg))
	}
}

func pathContains(parent, child string) bool {
	return parent == child || parent == "/" || (len(child) > len(parent) && child[len(parent)] == '/' && strings.HasPrefix(child, parent))
}

// Resolve explicit local model paths to the most specific mount in the
// consuming container. A read-only nested volume can shadow a writable parent.
// Without an explicit location, /models is only a review heuristic.
func (m *modelOptions) modelMounts(mounts []manifestMount) []manifestMount {
	var out []manifestMount
	if len(m.paths) == 0 {
		for _, v := range mounts {
			if pathContains("/models", path.Clean(v.Path)) {
				out = append(out, v)
			}
		}
		return out
	}
	for _, file := range m.paths {
		var best manifestMount
		depth := 0
		for _, v := range mounts {
			dir := path.Clean(v.Path)
			if len(dir) > depth && pathContains(dir, file) {
				best = v
				depth = len(dir)
			}
		}
		if depth > 0 {
			out = append(out, best)
		}
	}
	return out
}

// Only compare declared volumes with literal path components. Distinct
// names never establish a shared backend. A mount without readOnly cannot
// prove that the storage system permits writes.
func (m manifestStorage) modelAccess(c manifestContainer, opts *modelOptions) (self, other bool) {
	for _, v := range opts.modelMounts(c.Mounts) {
		if kind := m.types[v.Name]; kind == "" {
			opts.incomplete = true
			continue
		} else if kind == "mutable-image" {
			opts.mutableImage = true
			continue
		} else if kind != "storage" && kind != "host" {
			continue
		}
		self = self || !v.ReadOnly
		if v.SubPathExpr != "" {
			opts.incomplete = true
			continue
		}
		one := path.Clean("/" + v.SubPath)
		for _, w := range m.writers[v.Name] {
			if w.container == c.Name {
				continue
			}
			if w.subPath == "" {
				opts.incomplete = true
				continue
			}
			if pathContains(one, w.subPath) || pathContains(w.subPath, one) {
				other = true
			}
		}
	}
	return self, other
}

func (m modelOptions) findings(add addManifestIssue, tools bool, a containerAccess, shared bool) {
	if m.incomplete {
		add("model-coverage", "AI", "review", "Model storage comparison incomplete", "A dynamic path, unresolved volume or excessive path count limits the overlap check.", "Keep model storage separate from writable paths and resolve mount names in an approved staging inventory.", "Compare the effective mounts and the signed model digest before and after restart.", "NIST AI RMF 1.0 · MEASURE")
	}
	if shared {
		add("model-writer", "AI", "review", "Another container may write to model storage", "An init, sidecar or other container mounts overlapping storage without a read-only restriction. If it can replace files, the service could load different weights even with a read-only consumer.", "Separate caches from model storage and allow only the approved producer to populate it.", "Verify write permissions, the producer identity and the model digest before loading and after restart.", "OWASP LLM03:2025 · Supply Chain")
	}
	if m.localMedia {
		add("local-media", "AI", "review", "Local media path permitted", "If the server accepts caller-selected local media, files accessible under that path may be processed with the service identity.", "Disable local file input where possible or use a dedicated read-only directory without credentials or tenant data.", "Check the effective directory and test file access boundaries with harmless isolated fixtures.", "OWASP LLM02:2025 · Sensitive Information Disclosure")
	}
	if m.lora && m.mutable {
		add("adapter-updates", "AI", "high", "Runtime adapter changes requested", "The configuration enables adapters and requests dynamic updates. If honored, model behavior may change outside the reviewed image build.", "Disable runtime loading and bind each approved adapter to the model release and a signed digest.", "Check which adapters are active after restart and that only approved updates are accepted.", "OWASP LLM03:2025 · Supply Chain")
	}
	if tools && (a.token || a.secretEnv || a.mountedCredential) {
		add("tool-credentials", "AI", "high", "Possible tool use alongside credentials", "If tools share this process's credentials, untrusted input could influence actions with those privileges. Tool execution and actual access are unverified.", "Move credentials behind a narrowly authorized broker and require independent authorization for sensitive actions.", "Using disposable identities, confirm denied actions stay blocked and model output never receives credentials.", "OWASP LLM06:2025 · Excessive Agency")
	}
}
