package kube

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"

	"github.com/radmike78/scanner/pkg/asset"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
)

// Count selections in an export. Rules can be additive, and enforcement by
// the cluster network provider cannot be inferred from an object list.
type networkPolicy struct {
	ns, name        string
	selector        labels.Selector
	ingress, egress bool
}

func (o *Objects) addPolicy(raw []byte) error {
	bad := errors.New("invalid, duplicate or unsupported NetworkPolicy")
	var doc struct {
		Version  string         `json:"apiVersion"`
		Metadata meta           `json:"metadata"`
		Spec     jsontext.Value `json:"spec"`
	}
	var spec struct {
		Selector *struct {
			Match       map[string]string `json:"matchLabels"`
			Expressions []struct {
				Key    string   `json:"key"`
				Op     string   `json:"operator"`
				Values []string `json:"values"`
			} `json:"matchExpressions"`
		} `json:"podSelector"`
		Types []string         `json:"policyTypes"`
		In    []jsontext.Value `json:"ingress"`
		Out   []jsontext.Value `json:"egress"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Version != "networking.k8s.io/v1" || doc.Metadata.Namespace == "" || doc.Metadata.Name == "" || json.Unmarshal(doc.Spec, &spec, json.RejectUnknownMembers(true)) != nil || spec.Selector == nil {
		return bad
	}
	for _, rules := range [][]jsontext.Value{spec.In, spec.Out} {
		for _, rule := range rules {
			if rule.Kind() != '{' {
				return bad
			}
		}
	}
	p := networkPolicy{ns: doc.Metadata.Namespace, name: doc.Metadata.Name, selector: labels.NewSelector()}
	if len(o.policies) >= 4096 || len(spec.Selector.Match)+len(spec.Selector.Expressions) > 128 {
		return bad
	}
	for _, prev := range o.policies {
		if prev.ns == p.ns && prev.name == p.name {
			return bad
		}
	}
	// Collect requirements before Add to avoid repeatedly sorting a selector.
	var terms []labels.Requirement
	for k, v := range spec.Selector.Match {
		req, err := labels.NewRequirement(k, selection.Equals, []string{v})
		if err != nil {
			return bad
		}
		terms = append(terms, *req)
	}
	ops := map[string]selection.Operator{"In": selection.In, "NotIn": selection.NotIn, "Exists": selection.Exists, "DoesNotExist": selection.DoesNotExist}
	for _, e := range spec.Selector.Expressions {
		op, ok := ops[e.Op]
		if !ok || len(e.Values) > 256 {
			return bad
		}
		req, err := labels.NewRequirement(e.Key, op, e.Values)
		if err != nil {
			return bad
		}
		terms = append(terms, *req)
	}
	p.selector = p.selector.Add(terms...)
	if len(spec.Types) == 0 {
		p.ingress = true
		p.egress = len(spec.Out) > 0
	}
	for _, d := range spec.Types {
		switch {
		case d == "Ingress" && !p.ingress:
			p.ingress = true
		case d == "Egress" && !p.egress:
			p.egress = true
		default:
			return bad
		}
	}
	if !p.egress && len(spec.Out) > 0 || !p.ingress && len(spec.In) > 0 {
		return bad
	}
	o.policies = append(o.policies, p)
	return nil
}

func (o *Objects) policyCoverage(ns string, set labels.Set) *asset.NetworkSelection {
	if len(o.policies) == 0 || ns == "" {
		return nil
	}
	var result asset.NetworkSelection
	for _, p := range o.policies {
		if p.ns != ns || !p.selector.Matches(set) {
			continue
		}
		if p.ingress {
			result.Ingress++
		}
		if p.egress {
			result.Egress++
		}
	}
	return &result
}
