package kube

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
)

// OwnerReview contains a single edit. Never send the original file, templates
// or unrelated values back to the client. Renders are operator-supplied.
type OwnerReview struct {
	Tool            string    `json:"tool"`
	WorkloadFile    string    `json:"workload_file"`
	WorkloadSHA     string    `json:"workload_sha256"`
	Proposal        string    `json:"proposal_sha256"`
	Edit            OwnerEdit `json:"edit"`
	CandidateRender string    `json:"candidate_render_sha256,omitempty"`
	RecoveryRender  string    `json:"recovery_render_sha256,omitempty"`
	ReviewSHA       string    `json:"review_sha256"`
}

type OwnerEdit struct {
	Name      string `json:"name"`
	Offset    int    `json:"byte_offset"`
	Before    string `json:"before"`
	After     string `json:"after"`
	Source    string `json:"sha256"`
	Candidate string `json:"candidate_sha256"`
}

var (
	ownerMismatch  = errors.New("use local Kustomize resources including the original file or Helm values with one matching digest and no hardening edits. Multiple resources and nested image values need both renders")
	renderMismatch = errors.New("the supplied render differs from the reviewed workload or proposed changes")
	localResource  = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,160}\.(yaml|yml|json)$`)
)

// PreviewOwner binds a proposal to its source owner and checks supplied
// renderings offline. It grants no authority to run templates or roll out.
func PreviewOwner(manifest []byte, workloadFile, owner string, source, candidate, recovery []byte, review ChangeReview) (OwnerReview, error) {
	var empty OwnerReview
	if !localResource.MatchString(workloadFile) || strings.Contains(workloadFile, "..") || strings.EqualFold(workloadFile, owner) || len(source) > 128<<10 || len(source) == 0 || bytes.Contains(source, []byte("{{")) || bytes.IndexByte(source, 0) >= 0 {
		return empty, ownerMismatch
	}
	proposed, err := RenderCandidate(manifest, review)
	if err != nil {
		return empty, ownerMismatch
	}
	doc, err := decodeDocument(source)
	if err != nil {
		return empty, ownerMismatch
	}
	info := OwnerReview{WorkloadFile: workloadFile, WorkloadSHA: review.SourceSHA256, Proposal: review.ProposalSHA256}
	edit := OwnerEdit{Name: owner, Source: checksum(source)}
	switch owner {
	case "values.yaml", "values.yml", "values.json":
		info.Tool = "Helm"
		err = helmOwner(&edit, source, doc, manifest, review, candidate != nil && recovery != nil)
	case "kustomization.yaml", "kustomization.yml":
		info.Tool = "Kustomize"
		err = overlayOwner(&edit, source, doc, workloadFile, review, candidate != nil && recovery != nil)
	default:
		return empty, ownerMismatch
	}
	if err != nil {
		return empty, err
	}
	// Independently reparse the edited file. A unique lexical token alone
	// cannot prove it corresponded to the intended field.
	revised := append(bytes.Clone(source[:edit.Offset]), edit.After...)
	revised = append(revised, source[edit.Offset+len(edit.Before):]...)
	actual, err := decodeDocument(revised)
	if err != nil || len(revised) > 128<<10 || !reflect.DeepEqual(doc, actual) {
		return empty, ownerMismatch
	}
	edit.Candidate = checksum(revised)
	info.Edit = edit
	if candidate != nil {
		if !sameWorkload(proposed, candidate) {
			return empty, renderMismatch
		}
		info.CandidateRender = checksum(candidate)
	}
	if recovery != nil {
		if candidate == nil || !sameWorkload(manifest, recovery) {
			return empty, renderMismatch
		}
		info.RecoveryRender = checksum(recovery)
	}
	data, err := json.Marshal(info)
	if err != nil {
		return empty, ownerMismatch
	}
	info.ReviewSHA = checksum(data)
	return info, nil
}

func sameWorkload(a, b []byte) bool {
	x, e1 := Manifest(a)
	y, e2 := Manifest(b)
	return e1 == nil && e2 == nil && reflect.DeepEqual(x, y)
}

func helmOwner(edit *OwnerEdit, source []byte, doc map[string]any, manifest []byte, r ChangeReview, compared bool) error {
	if r.Digest == "" || r.Harden || len(r.Changes) != 1 || doc["kind"] != nil || doc["apiVersion"] != nil {
		return ownerMismatch
	}
	obj, err := Manifest(manifest)
	if err != nil {
		return ownerMismatch
	}
	spec, err := PodTemplate(obj)
	if err != nil {
		return ownerMismatch
	}
	target, _, err := selectContainer(obj, spec, r.Container)
	if err != nil {
		return ownerMismatch
	}
	image, _ := target["image"].(string)
	repo, from, _ := strings.Cut(image, "@")
	// A chart might drive multiple containers from one value. Refuse a
	// known duplicate and require the actual render for contextual checks.
	if bytes.Count(source, []byte(from)) != 1 {
		return ownerMismatch
	}
	for _, key := range []string{"containers", "initContainers", "ephemeralContainers"} {
		all, _ := spec[key].([]any)
		for _, entry := range all {
			item, _ := entry.(map[string]any)
			if item["name"] != r.Container && item["image"] == image {
				return ownerMismatch
			}
		}
	}
	if _, ok := doc["image"]; !ok && compared {
		// Chart subvalues under one or two plain mapping keys are supported
		// only after both renders were supplied. Exactly one key can own it.
		var match map[string]any
		var find func(map[string]any, int) bool
		find = func(parent map[string]any, depth int) bool {
			for name, v := range parent {
				if name == "image" {
					if match != nil {
						return false
					}
					match = parent
					continue
				}
				if nested, ok := v.(map[string]any); ok && depth < 2 {
					if !find(nested, depth+1) {
						return false
					}
				}
			}
			return true
		}
		if !find(doc, 0) || match == nil {
			return ownerMismatch
		}
		doc = match
	}
	switch v := doc["image"].(type) {
	case string:
		if v != image {
			return ownerMismatch
		}
		doc["image"] = repo + "@" + r.Digest
	case map[string]any:
		if v["repository"] != repo || v["digest"] != from {
			return ownerMismatch
		}
		for k := range v {
			if k != "repository" && k != "digest" && k != "pullPolicy" {
				return ownerMismatch
			}
		}
		v["digest"] = r.Digest
	default:
		return ownerMismatch
	}
	edit.Before, edit.After, edit.Offset = from, r.Digest, bytes.Index(source, []byte(from))
	return nil
}

func overlayOwner(edit *OwnerEdit, source []byte, doc map[string]any, workloadFile string, r ChangeReview, compared bool) error {
	resources, ok := doc["resources"].([]any)
	if !ok || len(resources) == 0 || len(resources) > 32 || len(resources) > 1 && !compared || len(doc) != 3 || doc["apiVersion"] != "kustomize.config.k8s.io/v1beta1" || doc["kind"] != "Kustomization" || source[len(source)-1] != '\n' {
		return ownerMismatch
	}
	seen := map[string]bool{}
	for _, raw := range resources {
		name, ok := raw.(string)
		if !ok || !localResource.MatchString(name) || strings.Contains(name, "..") || strings.EqualFold(name, edit.Name) || seen[strings.ToLower(name)] {
			return ownerMismatch
		}
		seen[strings.ToLower(name)] = true
	}
	found := false
	for _, raw := range resources {
		if raw == workloadFile {
			found = true
		}
	}
	if !found {
		return ownerMismatch
	}
	// JSON6902 tests still guard API version, identity, container and original
	// image in case an external render tool chooses an unexpected resource.
	parts := strings.Split(r.Workload, "/")
	target := map[string]any{"kind": parts[0], "namespace": regexp.QuoteMeta(parts[1]), "name": regexp.QuoteMeta(parts[2])}
	patch, err := json.Marshal(r.Patch)
	if err != nil {
		return ownerMismatch
	}
	doc["patches"] = []any{map[string]any{"target": target, "patch": string(patch)}}
	line, err := json.Marshal(doc["patches"])
	if err != nil {
		return ownerMismatch
	}
	edit.Offset = len(source) - 1
	edit.Before = "\n"
	edit.After = "\npatches: " + string(line) + "\n"
	return nil
}
