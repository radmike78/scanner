package kube

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

type PolicyEdit struct {
	Workload  string            `json:"workload"`
	Source    string            `json:"source"`
	Policy    string            `json:"policy"`
	Account   string            `json:"account,omitzero"`
	Edit      OwnerEdit         `json:"edit"`
	Path      string            `json:"path"`
	Before    int               `json:"before"`
	After     int               `json:"after"`
	Measure   string            `json:"measure"`
	Impact    string            `json:"impact"`
	Verify    string            `json:"verify"`
	Recovery  string            `json:"recovery"`
	Reference string            `json:"reference"`
	Inputs    map[string]string `json:"inputs"`
	ReviewSHA string            `json:"review_sha256"`
}

var badPolicy = errors.New("use a matching namespaced binding and role, or a selected network policy with an explicit direction and one unrestricted rule")

// PreviewPolicy only removes a specific account subject or empty traffic
// rule. It never edits a shared Role, synthesizes permissions, or contacts a
// cluster. Only the removed bytes and hashes leave the processor.
func PreviewPolicy(files map[string][]byte, mode string) (PolicyEdit, error) {
	var empty PolicyEdit
	manifest, err := Manifest(files["workload.yaml"])
	if err != nil || len(files) > 16 {
		return empty, badPolicy
	}
	meta, _ := manifest["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	name, _ := meta["name"].(string)
	if len(validation.IsDNS1123Label(ns)) != 0 || len(validation.IsDNS1123Subdomain(name)) != 0 {
		return empty, badPolicy
	}
	result := PolicyEdit{Workload: fmt.Sprintf("%v/%s/%s", manifest["kind"], ns, name), Source: checksum(files["workload.yaml"]), Inputs: map[string]string{}}
	spec, _ := PodTemplate(manifest)
	sa, declared := spec["serviceAccountName"].(string)
	if !declared || sa == "" {
		sa = "default"
	}
	if spec["serviceAccountName"] != nil && !declared || spec["serviceAccount"] != nil && spec["serviceAccount"] != sa || len(validation.IsDNS1123Subdomain(sa)) != 0 {
		return empty, badPolicy
	}
	targetLabels := manifest
	path := strings.Split(strings.TrimPrefix(templatePath(manifest), "/"), "/")
	for _, field := range path[:len(path)-1] {
		targetLabels, _ = targetLabels[field].(map[string]any)
	}
	targetMeta, _ := targetLabels["metadata"].(map[string]any)
	labelsRaw, _ := targetMeta["labels"].(map[string]any)
	set := labels.Set{}
	for k, v := range labelsRaw {
		label, ok := v.(string)
		if !ok || len(validation.IsQualifiedName(k)) != 0 || len(validation.IsValidLabelValue(label)) != 0 {
			return empty, badPolicy
		}
		set[k] = label
	}
	raw := files["policy.json"]
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return empty, badPolicy
	}
	seen := map[string]bool{}
	ctx := NewObjects()
	var policy map[string]any
	var broad int
	for filename, data := range files {
		result.Inputs[filename] = checksum(data)
		if filename == "workload.yaml" {
			continue
		}
		doc, err := decodeDocument(data)
		if err != nil {
			return empty, badPolicy
		}
		metadata, _ := doc["metadata"].(map[string]any)
		id, _ := metadata["name"].(string)
		kind, _ := doc["kind"].(string)
		if metadata["namespace"] != ns || len(validation.IsDNS1123Subdomain(id)) != 0 || seen[kind+"/"+id] {
			return empty, badPolicy
		}
		seen[kind+"/"+id] = true
		if filename == "policy.json" {
			policy = doc
			result.Policy = kind + "/" + ns + "/" + id
		}
		encoded, err := json.Marshal(doc)
		if err != nil || ctx.AddObject(encoded) != nil {
			return empty, badPolicy
		}
		if mode == "access" {
			if doc["apiVersion"] != "rbac.authorization.k8s.io/v1" || kind != "RoleBinding" && kind != "Role" {
				return empty, badPolicy
			}
			if kind == "RoleBinding" {
				ref, _ := doc["roleRef"].(map[string]any)
				if ref["apiGroup"] != "rbac.authorization.k8s.io" || ref["kind"] != "Role" {
					return empty, badPolicy
				}
			}
			continue
		}
		if (mode != "ingress" && mode != "egress") || kind != "NetworkPolicy" || len(ctx.policies) == 0 {
			return empty, badPolicy
		}
		profile := ctx.policies[len(ctx.policies)-1]
		if !profile.selector.Matches(set) {
			if filename == "policy.json" {
				return empty, badPolicy
			}
			continue
		}
		policySpec, _ := doc["spec"].(map[string]any)
		rules, _ := policySpec[mode].([]any)
		for _, rule := range rules {
			entry, ok := rule.(map[string]any)
			if !ok {
				return empty, badPolicy
			}
			if len(entry) == 0 {
				broad++
			}
		}
	}
	list := policy
	key := "subjects"
	arrayPath := "/subjects"
	if mode == "access" {
		if policy["kind"] != "RoleBinding" {
			return empty, badPolicy
		}
		for _, binding := range ctx.Bindings {
			rules, exists := ctx.Roles["Role/"+ns+"/"+binding.RoleRef.Name]
			if !exists {
				return empty, badPolicy
			}
			if !bindsTo(binding, ns, sa) {
				continue
			}
			if binding.Name == policy["metadata"].(map[string]any)["name"] {
				risky := false
				for _, rule := range rules {
					if len(rule.APIGroups) == 0 || len(rule.Resources) == 0 || len(rule.Verbs) == 0 {
						return empty, badPolicy
					}
					if len(risks(rule, ns)) > 0 {
						risky = true
					}
				}
				if !risky {
					return empty, badPolicy
				}
			}
			result.Before += len(rules)
		}
		result.Account = ns + "/" + sa
		result.Measure = "Role rules granted by supplied bindings"
		result.Impact = "Removing this subject revokes all permissions from this binding for the selected service account. Other workloads sharing it may lose access. Other bindings can still grant access."
		result.Verify = "Compare effective permissions with namespace-scoped access reviews. Exercise required transactions on all affected workloads before promotion."
		result.Recovery = "Restoring this binding can reintroduce sensitive access. Recheck the account and all inherited grants."
		result.Reference = "Kubernetes RBAC good practices · least privilege"
	} else {
		list, _ = policy["spec"].(map[string]any)
		selector, _ := list["podSelector"].(map[string]any)
		terms, _ := selector["matchLabels"].(map[string]any)
		directions, _ := list["policyTypes"].([]any)
		want := "Ingress"
		if mode == "egress" {
			want = "Egress"
		}
		if len(terms) == 0 || !slices.Contains(directions, any(want)) {
			return empty, badPolicy
		}
		key = mode
		arrayPath = "/spec/" + mode
		result.Before, result.After = broad, broad-1
		result.Measure = "Explicit empty " + mode + " rules selecting this workload"
		result.Impact = "Removing this unrestricted rule can stop traffic to or from every matching Pod. Other rules or additive policies can still allow it."
		result.Verify = "Check all selectors, DNS, probes and required application traffic in staging. Confirm allowed and denied flows on the actual network provider."
		result.Recovery = "Reversal restores the unrestricted traffic rule for every matching Pod."
		result.Reference = "Kubernetes Network Policies · additive policy rules"
	}
	rules, _ := list[key].([]any)
	index := -1
	for i, item := range rules {
		row, ok := item.(map[string]any)
		if !ok {
			return empty, badPolicy
		}
		match := len(row) == 0
		if mode == "access" {
			if row["kind"] != "ServiceAccount" || row["namespace"] != ns || len(row) != 3 {
				return empty, badPolicy
			}
			match = row["name"] == sa
		}
		if match {
			if index != -1 {
				return empty, badPolicy
			}
			index = i
		}
	}
	if index < 0 {
		return empty, badPolicy
	}
	result.Path = fmt.Sprintf("%s/%d", arrayPath, index)
	// Keep all other bytes including indentation, key order and annotations.
	edit, candidate, err := removeItem(raw, arrayPath, index, len(rules))
	if err != nil {
		return empty, badPolicy
	}
	list[key] = slices.Delete(rules, index, index+1)
	actual, err := decodeDocument(candidate)
	if err != nil || !reflect.DeepEqual(policy, actual) || NewObjects().AddObject(candidate) != nil {
		return empty, badPolicy
	}
	result.Edit = edit
	if mode == "access" {
		after := NewObjects()
		after.Roles = ctx.Roles
		after.RBACProvided = true
		for _, b := range ctx.Bindings {
			if b.Name != policy["metadata"].(map[string]any)["name"] {
				after.Bindings = append(after.Bindings, b)
			}
		}
		if after.AddObject(candidate) != nil {
			return empty, badPolicy
		}
		result.After = len(after.identity(ns, sa, PodSpec{}).Grants)
		if result.After >= result.Before {
			return empty, badPolicy
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return empty, badPolicy
	}
	result.ReviewSHA = checksum(encoded)
	return result, nil
}

func removeItem(src []byte, path string, index, count int) (OwnerEdit, []byte, error) {
	d := jsontext.NewDecoder(bytes.NewReader(src))
	for {
		token, err := d.ReadToken()
		if err != nil {
			return OwnerEdit{}, nil, badPolicy
		}
		if token.Kind() == '[' && string(d.StackPointer()) == path {
			break
		}
	}
	for range index {
		if d.SkipValue() != nil {
			return OwnerEdit{}, nil, badPolicy
		}
	}
	start := d.InputOffset()
	if d.SkipValue() != nil {
		return OwnerEdit{}, nil, badPolicy
	}
	end := d.InputOffset()
	if index == 0 && count > 1 {
		sep := bytes.IndexByte(src[end:], ',')
		if sep < 0 {
			return OwnerEdit{}, nil, badPolicy
		}
		end += int64(sep + 1)
	}
	if end-start > 4096 {
		return OwnerEdit{}, nil, badPolicy
	}
	candidate := append(bytes.Clone(src[:start]), src[end:]...)
	edit := OwnerEdit{Name: "policy.json", Offset: len(src[:start]), Before: string(src[start:end]), Source: checksum(src), Candidate: checksum(candidate)}
	return edit, candidate, nil
}
