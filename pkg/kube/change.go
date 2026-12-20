package kube

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"k8s.io/apimachinery/pkg/util/validation"
)

// PatchOperation is an RFC 6902 edit for a reviewed source document.
// No operation addresses secrets, environment variables, or arbitrary paths.
type PatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// ChangeReview is a source-bound proposal, never a rollout approval.
type ChangeReview struct {
	Workload        string           `json:"workload"`
	Container       string           `json:"container"`
	Digest          string           `json:"digest,omitempty"`
	Harden          bool             `json:"harden"`
	SourceSHA256    string           `json:"source_sha256"`
	CandidateSHA256 string           `json:"candidate_sha256"`
	ProposalSHA256  string           `json:"proposal_sha256"`
	Changes         []string         `json:"changes"`
	Patch           []PatchOperation `json:"patch"`
	RollbackPatch   []PatchOperation `json:"rollback_patch"`
	Impact          string           `json:"impact"`
	Verify          string           `json:"verify"`
	Recovery        string           `json:"recovery"`
}

var digestID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var repoPart = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*$`)
var unsafeContext = errors.New("security settings need manual review before hardening")

func pinnedImage(image string) (string, bool) {
	repo, digest, ok := strings.Cut(image, "@")
	if !ok || len(repo) > 255 || !digestID.MatchString(digest) {
		return "", false
	}
	if _, err := name.NewDigest(image, name.StrictValidation); err != nil {
		return "", false
	}
	host, path, ok := strings.Cut(repo, "/")
	domain, port, withPort := strings.Cut(host, ":")
	if withPort {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", false
		}
	}
	if !ok || len(validation.IsDNS1123Subdomain(domain)) != 0 {
		return "", false
	}
	for part := range strings.SplitSeq(path, "/") {
		if !repoPart.MatchString(part) {
			return "", false
		}
	}
	return repo, true
}

func selectContainer(obj, spec map[string]any, target string) (map[string]any, string, error) {
	seen := map[string]bool{}
	var selected map[string]any
	var path string
	for _, group := range []string{"containers", "initContainers"} {
		raw, present := spec[group]
		if !present {
			continue
		}
		items, ok := raw.([]any)
		if !ok || len(items) > 128 {
			return nil, "", invalidManifest
		}
		for i, entry := range items {
			item, _ := entry.(map[string]any)
			n, _ := item["name"].(string)
			if len(validation.IsDNS1123Label(n)) != 0 || seen[n] {
				return nil, "", errors.New("each container must have a unique Kubernetes name")
			}
			seen[n] = true
			if n == target {
				selected = item
				path = fmt.Sprintf("%s/%s/%d", templatePath(obj), group, i)
			}
		}
	}
	if selected == nil {
		return nil, "", errors.New("choose an existing container by name")
	}
	return selected, path, nil
}

func checksum(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// PreviewChange derives a reversible edit for one container without contacting
// a registry, resolving a tag, applying a patch or running an image.
func PreviewChange(manifest []byte, container, digest string, harden bool) (ChangeReview, error) {
	r, _, err := planChange(manifest, container, digest, harden)
	return r, err
}

// RenderCandidate recomputes the review against the exact original and rejects
// substituted operations. Callers must separately authenticate the proposal.
func RenderCandidate(manifest []byte, review ChangeReview) ([]byte, error) {
	expect, candidate, err := planChange(manifest, review.Container, review.Digest, review.Harden)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(expect, review) {
		return nil, errors.New("source or proposed workload changes differ from review")
	}
	return candidate, nil
}

func planChange(manifest []byte, container, digest string, harden bool) (ChangeReview, []byte, error) {
	var empty ChangeReview
	obj, err := Manifest(manifest)
	if err != nil {
		return empty, nil, err
	}
	spec, err := PodTemplate(obj)
	if err != nil {
		return empty, nil, err
	}
	meta, _ := obj["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	id, _ := meta["name"].(string)
	if len(validation.IsDNS1123Label(ns)) != 0 || len(validation.IsDNS1123Subdomain(id)) != 0 {
		return empty, nil, errors.New("set explicit Kubernetes namespace and workload name")
	}
	item, path, err := selectContainer(obj, spec, container)
	if err != nil {
		return empty, nil, err
	}
	image, _ := item["image"].(string)
	repo, ok := pinnedImage(image)
	if !ok {
		return empty, nil, errors.New("pin the selected image to a registry, repository and SHA-256 digest without a tag")
	}
	if digest != "" && !digestID.MatchString(digest) {
		return empty, nil, errors.New("use sha256 followed by a colon and 64 lowercase hexadecimal digits")
	}
	next := image
	if digest != "" {
		next = repo + "@" + digest
	}

	r := ChangeReview{
		Workload: fmt.Sprintf("%s/%s/%s", obj["kind"], ns, id), Container: container, Digest: digest, Harden: harden,
		SourceSHA256: checksum(manifest),
		Impact:       "Replacing pods can interrupt requests.",
		Verify:       "Check policy and image signatures, validate a server dry run in staging, then test readiness, restart, and an application transaction. Reassess the candidate digest.",
		Recovery:     "If checks fail, halt promotion. Obtain recovery approval, restore the reviewed source and compare readiness and findings with the original.",
	}
	switch obj["kind"] {
	case "CronJob":
		r.Impact = "A changed template only affects future jobs. Check the next scheduled run."
	case "Job", "Pod":
		r.Impact = "Immutable fields may require recreation. Verify that restarting work cannot duplicate transactions."
	case "ReplicaSet":
		r.Impact = "Existing pods may persist. Update the owning controller in source and verify replacement pods."
	}
	for _, op := range []PatchOperation{
		{"test", "/apiVersion", obj["apiVersion"]}, {"test", "/kind", obj["kind"]},
		{"test", "/metadata/namespace", ns}, {"test", "/metadata/name", id}, {"test", path + "/name", container},
	} {
		r.Patch = append(r.Patch, op)
		r.RollbackPatch = append(r.RollbackPatch, op)
	}
	if next == image {
		op := PatchOperation{"test", path + "/image", image}
		r.Patch = append(r.Patch, op)
		r.RollbackPatch = append(r.RollbackPatch, op)
	} else {
		r.edit(item, path, "image", next, "Replace the image digest in the same repository.")
		r.Recovery += " The original image can reintroduce its package exposures."
	}
	if harden {
		if err := r.restrict(spec, item, path); err != nil {
			return empty, nil, err
		}
	}
	if len(r.Changes) == 0 {
		return empty, nil, errors.New("no workload change requested or required")
	}
	candidate, err := json.Marshal(obj)
	if err != nil || NewObjects().AddObject(candidate) != nil {
		return empty, nil, invalidManifest
	}
	r.CandidateSHA256 = checksum(candidate)
	encoded, err := json.Marshal(r)
	if err != nil {
		return empty, nil, invalidManifest
	}
	r.ProposalSHA256 = checksum(encoded)
	return r, candidate, nil
}

// edit only touches known fields. Preserve unrelated settings including custom
// profiles and never place the complete container in either patch.
func (r *ChangeReview) edit(obj map[string]any, path, key string, v any, description string) {
	before, present := obj[key]
	if reflect.DeepEqual(before, v) {
		return
	}
	field := path + "/" + key
	var reverse PatchOperation
	if present {
		r.Patch = append(r.Patch, PatchOperation{"test", field, before}, PatchOperation{"replace", field, v})
		reverse = PatchOperation{"replace", field, before}
	} else {
		r.Patch = append(r.Patch, PatchOperation{"add", field, v})
		reverse = PatchOperation{"remove", field, nil}
	}
	r.RollbackPatch = append(r.RollbackPatch, PatchOperation{"test", field, v}, reverse)
	r.Changes = append(r.Changes, description)
	obj[key] = v
}

func object(m map[string]any, key string) (map[string]any, bool) {
	if v, exists := m[key]; exists {
		obj, ok := v.(map[string]any)
		return obj, ok
	}
	return nil, true
}

func (r *ChangeReview) restrict(spec, item map[string]any, path string) error {
	pod, pok := object(spec, "securityContext")
	sc, ok := object(item, "securityContext")
	system, sok := object(spec, "os")
	if !pok || !ok || !sok || (system != nil && system["name"] != "linux") || pod["windowsOptions"] != nil || sc["windowsOptions"] != nil {
		return unsafeContext
	}
	uid, present := sc["runAsUser"]
	if !present {
		uid, present = pod["runAsUser"]
	}
	if present {
		n, ok := uid.(json.Number)
		id, err := n.Int64()
		if !ok || err != nil || id <= 0 {
			return unsafeContext
		}
	}
	// Preserve a more specific inherited or local profile. An explicitly
	// unconfined container cannot simply inherit a custom pod profile.
	profile, present := sc["seccompProfile"]
	if !present {
		profile, present = pod["seccompProfile"]
	}
	setDefault := !present
	if present {
		cfg, _ := profile.(map[string]any)
		switch cfg["type"] {
		case "RuntimeDefault":
			if len(cfg) != 1 {
				return unsafeContext
			}
		case "Localhost":
			file, ok := cfg["localhostProfile"].(string)
			if !ok || file == "" || len(cfg) != 2 {
				return unsafeContext
			}
		case "Unconfined":
			if len(cfg) != 1 {
				return unsafeContext
			}
			setDefault = true
		default:
			return unsafeContext
		}
	}
	caps, ok := object(sc, "capabilities")
	if !ok {
		return unsafeContext
	}
	for k, v := range caps {
		entries, ok := v.([]any)
		if !ok || (k != "add" && k != "drop") || len(entries) > 64 {
			return unsafeContext
		}
		for _, entry := range entries {
			flag, ok := entry.(string)
			if !ok || !linuxCapability.MatchString(flag) {
				return unsafeContext
			}
		}
	}
	start := len(r.Changes)
	type restriction struct {
		key     string
		value   any
		purpose string
	}
	fields := []restriction{
		{"privileged", false, "Disable privileged mode."},
		{"allowPrivilegeEscalation", false, "Prevent processes from gaining additional privileges."},
		{"runAsNonRoot", true, "Require a non-root user."},
		{"capabilities", map[string]any{"drop": []any{"ALL"}}, "Drop all Linux capabilities."},
	}
	if setDefault {
		fields = append(fields, restriction{"seccompProfile", map[string]any{"type": "RuntimeDefault"}, "Use the runtime's default system-call restrictions."})
	}
	if sc == nil {
		settings := map[string]any{}
		for _, f := range fields {
			settings[f.key] = f.value
		}
		r.edit(item, path, "securityContext", settings, "Require a non-root, unprivileged process, prevent privilege escalation and drop all Linux capabilities.")
		if setDefault {
			r.Changes = append(r.Changes, fields[len(fields)-1].purpose)
		}
	} else {
		for _, f := range fields {
			if _, b := f.value.(bool); b {
				if prior, present := sc[f.key]; present {
					if _, valid := prior.(bool); !valid {
						return unsafeContext
					}
				}
			}
			r.edit(sc, path+"/securityContext", f.key, f.value, f.purpose)
		}
	}
	if len(r.Changes) != start {
		r.Impact += " A root-only image or a process that depends on elevated privileges or blocked system calls may fail to start."
		r.Recovery += " Restoring the prior context may restore excess permissions."
	}
	return nil
}

var linuxCapability = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,40}$`)
