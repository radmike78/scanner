package kube

import (
	"encoding/json/v2"
	"errors"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// AccountReview concerns one supplied workload, not the privileges of the
// Krino reader. It cannot be used to grant access or as a staging decision.
type AccountReview struct {
	Workload           string              `json:"workload"`
	Account            string              `json:"account"`
	Automount          string              `json:"automount"`
	ExplicitProjection bool                `json:"explicit_projection"`
	Bindings           int                 `json:"matching_bindings"`
	Unresolved         []string            `json:"unresolved"`
	Permissions        []AccountPermission `json:"permissions"`
	Inputs             map[string]string   `json:"inputs"`
	Scope              string              `json:"scope"`
	Verify             string              `json:"verify"`
	Reference          string              `json:"reference"`
}

type AccountPermission struct {
	Operation    string   `json:"operation"`
	Scope        string   `json:"scope"`
	Paths        []string `json:"paths"`
	Observation  string   `json:"observation"`
	Disagreement bool     `json:"disagreement"`
	Impact       string   `json:"impact"`
	Correction   string   `json:"correction"`
}

type accountCheck struct {
	group, resource, verb string
	cluster               bool
	impact, correction    string
}

// Deliberate finite checks, not an assertion of all effective permissions.
// RoleBindings to ClusterRoles confer only namespaced access.
var accountChecks = []accountCheck{
	{"", "secrets", "get", false, "An account credential could expose passwords and private keys in selected Secrets.", "Grant access only to required objects or mount the needed keys through a dedicated volume."},
	{"", "secrets", "list", false, "A list response can include Secret values, even without separate read permission.", "Remove bulk listing and use narrowly scoped reads where required."},
	{"", "secrets", "watch", false, "A watch may expose changes to confidential application settings.", "Use a scoped update mechanism and remove unnecessary watch access."},
	{"", "configmaps", "patch", false, "Changes to shared settings may affect other applications.", "Limit writes to a dedicated configuration owner."},
	{"", "pods", "create", false, "A new workload could request access to data or another identity if admission permits it.", "Separate deployment and runtime identities. Require workload admission controls."},
	{"", "pods/exec", "create", false, "An interactive session could change a running application or disclose its data.", "Reserve interactive access for audited operator sessions."},
	{"", "pods/exec", "get", false, "A streaming connection may permit interactive access to other containers.", "Remove runtime access to interactive sessions."},
	{"", "pods/attach", "create", false, "Access to a running process could expose sensitive output or affect its input.", "Restrict process attachment to approved support identities."},
	{"", "pods/ephemeralcontainers", "update", false, "Adding a diagnostic container could expose process data.", "Restrict workload debugging to approved support identities."},
	{"", "serviceaccounts/token", "create", false, "The account may be able to obtain credentials for other identities.", "Remove unnecessary token creation or restrict it to the required service accounts."},
	{"apps", "deployments", "patch", false, "Changes could replace application code or interrupt service.", "Reserve changes for the approved deployment controller."},
	{"apps", "statefulsets", "patch", false, "Changes could disrupt a stateful service or expose its persistent data.", "Limit changes to the service operator and test recovery before rollout."},
	{"batch", "jobs", "create", false, "New jobs may access data or consume resources outside the application.", "Use a narrowly scoped job controller with admission checks."},
	{rbacGroup, "rolebindings", "create", false, "The account may be able to delegate permissions subject to Kubernetes binding checks.", "Remove unnecessary access management rights from application identities."},
	{rbacGroup, "roles", "escalate", false, "Together with role writes, this can allow broader grants than the account holds.", "Separate role administration and remove escalation rights."},
	{rbacGroup, "clusterrolebindings", "create", true, "A new binding could grant permissions across namespaces if authorized.", "Separate cluster access administration from application execution."},
	{"", "nodes/proxy", "get", true, "Node proxy access can expose sensitive node services and workload data.", "Remove node proxy access from application identities."},
	{"", "serviceaccounts", "impersonate", false, "An application could act with another service account’s permissions within the allowed scope.", "Remove unnecessary identity delegation and audit any names still required."},
	{"", "users", "impersonate", true, "Actions could be authorized as another user.", "Remove impersonation rights from application identities."},
	{"", "namespaces", "delete", true, "Removing a namespace could interrupt services and remove stored data.", "Restrict namespace deletion to authorized cluster operators."},
}

func (c accountCheck) label() string {
	group := c.group
	if group == "" {
		group = "core"
	}
	return c.verb + " " + group + "/" + c.resource
}

var accessInput = errors.New("use an explicitly namespaced workload with matching account, RBAC v1 resources or scoped access decisions")
var accessName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}$`)

func covers(list []string, value string) bool {
	return slices.Contains(list, "*") || slices.Contains(list, value)
}

func (c accountCheck) matches(r Rule) bool {
	if !covers(r.Verbs, c.verb) || !covers(r.APIGroups, c.group) {
		return false
	}
	_, sub, has := strings.Cut(c.resource, "/")
	// A create on a top-level collection has no name at authorization time.
	if c.verb == "create" && !has && len(r.ResourceNames) > 0 {
		return false
	}
	return covers(r.Resources, c.resource) || has && slices.Contains(r.Resources, "*/"+sub)
}

// Decisions are supplied historical evidence only. Never request one from
// the cluster. The username, named groups, verb, API group, resource and
// namespace must match. Do not echo names, review reasons or extra data.
func decision(doc map[string]any, ns, sa string) (accountCheck, string, error) {
	var empty accountCheck
	var review struct {
		Spec struct {
			User       string   `json:"user"`
			Groups     []string `json:"groups"`
			Attributes struct {
				Namespace   string `json:"namespace"`
				Group       string `json:"group"`
				Version     string `json:"version"`
				Verb        string `json:"verb"`
				Resource    string `json:"resource"`
				Subresource string `json:"subresource"`
			} `json:"resourceAttributes"`
		} `json:"spec"`
		Status struct {
			Allowed *bool  `json:"allowed"`
			Denied  bool   `json:"denied"`
			Error   string `json:"evaluationError"`
			Reason  string `json:"reason"`
		} `json:"status"`
	}
	data, err := json.Marshal(map[string]any{"spec": doc["spec"], "status": doc["status"]})
	if err != nil || json.Unmarshal(data, &review, json.RejectUnknownMembers(true)) != nil || review.Spec.User != "system:serviceaccount:"+ns+":"+sa || review.Status.Allowed == nil || *review.Status.Allowed && review.Status.Denied {
		return empty, "", accessInput
	}
	slices.Sort(review.Spec.Groups)
	if !slices.Equal(review.Spec.Groups, []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + ns}) {
		return empty, "", accessInput
	}
	a := review.Spec.Attributes
	for _, c := range accountChecks {
		resource, sub, _ := strings.Cut(c.resource, "/")
		if c.group != a.Group || c.verb != a.Verb || resource != a.Resource || sub != a.Subresource || c.cluster && a.Namespace != "" || !c.cluster && a.Namespace != ns || a.Version != "" && a.Version != "v1" {
			continue
		}
		switch {
		case review.Status.Error != "":
			return c, "evaluation incomplete", nil
		case *review.Status.Allowed:
			return c, "allowed", nil
		case review.Status.Denied:
			return c, "denied", nil
		default:
			return c, "no opinion", nil
		}
	}
	return empty, "", accessInput
}

// Restrict the input to the exact API shapes understood here. We do not
// infer controller-expanded aggregation rules or the contents of a List.
func addAccessDocument(objects *Objects, doc map[string]any, ns, sa string, seen map[string]bool) error {
	kind, _ := doc["kind"].(string)
	meta, _ := doc["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	if !accessName.MatchString(name) || seen[kind+"/"+name] {
		return accessInput
	}
	seen[kind+"/"+name] = true
	if kind == "ServiceAccount" {
		if doc["apiVersion"] != "v1" || name != sa || meta["namespace"] != ns {
			return accessInput
		}
		account := ServiceAccount{}
		if raw, present := doc["automountServiceAccountToken"]; present {
			mount, ok := raw.(bool)
			if !ok {
				return accessInput
			}
			account.Automount = &mount
		}
		objects.Accounts[ns+"/"+name] = account
		return nil
	}

	cluster := kind == "ClusterRole" || kind == "ClusterRoleBinding"
	if doc["apiVersion"] != rbacGroup+"/v1" || cluster && meta["namespace"] != nil && meta["namespace"] != "" || !cluster && meta["namespace"] != ns {
		return accessInput
	}
	if cluster {
		ns = ""
	}
	switch kind {
	case "Role", "ClusterRole":
		rules, ok := doc["rules"].([]any)
		if !ok || len(rules) > 128 || doc["aggregationRule"] != nil {
			return accessInput
		}
		parsed := make([]Rule, 0, len(rules))
		for _, item := range rules {
			fields, ok := item.(map[string]any)
			var rule Rule
			b, err := json.Marshal(item)
			if !ok || err != nil || json.Unmarshal(b, &rule, json.RejectUnknownMembers(true)) != nil || len(rule.APIGroups) == 0 || len(rule.Resources) == 0 || len(rule.Verbs) == 0 {
				return accessInput
			}
			for _, key := range []string{"apiGroups", "verbs", "resources", "resourceNames"} {
				if fields[key] == nil {
					if key == "resourceNames" {
						continue
					}
					return accessInput
				}
				arr, ok := fields[key].([]any)
				if !ok || len(arr) > 128 {
					return accessInput
				}
				for _, v := range arr {
					s, ok := v.(string)
					if !ok || len(s) > 253 || key != "apiGroups" && s == "" {
						return accessInput
					}
				}
			}
			parsed = append(parsed, rule)
		}
		objects.Roles[kind+"/"+ns+"/"+name] = parsed
	case "RoleBinding", "ClusterRoleBinding":
		ref, _ := doc["roleRef"].(map[string]any)
		target, _ := ref["name"].(string)
		subjects, ok := doc["subjects"].([]any)
		if !ok || len(subjects) > 256 || !accessName.MatchString(target) || ref["apiGroup"] != rbacGroup ||
			ref["kind"] != "ClusterRole" && (cluster || ref["kind"] != "Role") {
			return accessInput
		}
		for _, raw := range subjects {
			subject, _ := raw.(map[string]any)
			id, _ := subject["name"].(string)
			if id == "" {
				return accessInput
			}
			switch subject["kind"] {
			case "ServiceAccount":
				space, _ := subject["namespace"].(string)
				if subject["namespace"] != nil && subject["namespace"] != space || subject["apiGroup"] != nil && subject["apiGroup"] != "" || len(validation.IsDNS1123Subdomain(id)) != 0 ||
					(cluster || space != "") && len(validation.IsDNS1123Label(space)) != 0 {
					return accessInput
				}
			case "User", "Group":
				if subject["namespace"] != nil && subject["namespace"] != "" || subject["apiGroup"] != nil && subject["apiGroup"] != rbacGroup {
					return accessInput
				}
			default:
				return accessInput
			}
		}
		b := Binding{Kind: kind, Namespace: ns, Name: name}
		refBytes, err := json.Marshal(ref)
		if err != nil || json.Unmarshal(refBytes, &b.RoleRef) != nil {
			return accessInput
		}
		subjectBytes, err := json.Marshal(subjects)
		if err != nil || json.Unmarshal(subjectBytes, &b.Subjects) != nil {
			return accessInput
		}
		objects.Bindings = append(objects.Bindings, b)
	default:
		return accessInput
	}
	return nil
}

func tokenReview(spec map[string]any, acct ServiceAccount, present bool) (string, bool, error) {
	setting := "No ServiceAccount supplied. Default automount behavior is unknown."
	if present {
		setting = "Account permits default token mounting."
		if acct.Automount != nil && !*acct.Automount {
			setting = "Account disables default token mounting."
		}
	}
	if v, ok := spec["automountServiceAccountToken"]; ok {
		flag, ok := v.(bool)
		if !ok {
			return "", false, accessInput
		}
		setting = "Workload requests default token mounting, overriding the account setting."
		if !flag {
			setting = "Workload disables default token mounting."
		}
	}
	// A volume declaration alone does not establish consumption. Require
	// a mount in an app, init or ephemeral container before reporting it.
	type consumer struct {
		Mounts []struct {
			Name string `json:"name"`
		} `json:"volumeMounts"`
	}
	var pod struct {
		Volumes []struct {
			Name      string `json:"name"`
			Projected struct {
				Sources []struct {
					Token *struct{} `json:"serviceAccountToken"`
				} `json:"sources"`
			} `json:"projected"`
		} `json:"volumes"`
		App   []consumer `json:"containers"`
		Init  []consumer `json:"initContainers"`
		Other []consumer `json:"ephemeralContainers"`
	}
	b, err := json.Marshal(spec)
	if err != nil || json.Unmarshal(b, &pod) != nil {
		return "", false, accessInput
	}
	projected := map[string]bool{}
	for _, vol := range pod.Volumes {
		for _, src := range vol.Projected.Sources {
			if src.Token != nil && vol.Name != "" {
				projected[vol.Name] = true
			}
		}
	}
	for _, group := range [][]consumer{pod.App, pod.Init, pod.Other} {
		for _, c := range group {
			for _, m := range c.Mounts {
				if projected[m.Name] {
					return setting, true, nil
				}
			}
		}
	}
	return setting, false, nil
}

// ReviewAccount joins the supplied account, workload, bindings, role rules
// and optional access decisions. It never contacts a cluster or grants access.
func ReviewAccount(files map[string][]byte) (*AccountReview, error) {
	if len(files) < 2 || len(files) > 16 {
		return nil, accessInput
	}
	workload, err := Manifest(files["workload.yaml"])
	if err != nil {
		return nil, accessInput
	}
	meta, _ := workload["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	name, _ := meta["name"].(string)
	spec, err := PodTemplate(workload)
	sa, _ := spec["serviceAccountName"].(string)
	if sa == "" {
		sa = "default"
	}
	if err != nil || len(validation.IsDNS1123Label(ns)) > 0 || len(validation.IsDNS1123Subdomain(name)) > 0 ||
		len(validation.IsDNS1123Subdomain(sa)) > 0 || spec["serviceAccount"] != nil && spec["serviceAccount"] != sa ||
		spec["serviceAccountName"] != nil && spec["serviceAccountName"] != "" && spec["serviceAccountName"] != sa {
		return nil, accessInput
	}
	out := &AccountReview{
		Workload: workload["kind"].(string) + "/" + ns + "/" + name, Account: ns + "/" + sa,
		Inputs: map[string]string{}, Unresolved: []string{}, Permissions: []AccountPermission{},
		Scope:     "Selected sensitive operations in this workload namespace and selected cluster-wide operations. Only supplied rules and built-in identity groups are considered. Missing permissions are unknown. Access reviews are unverified historical observations.",
		Verify:    "Review every path with the account owner. Check actual token mounts and current authorization decisions before changing permissions. Test dependent workloads in staging and retain the approved bindings for recovery.",
		Reference: "Kubernetes v1.34 · RBAC good practices and service accounts · NIST SP 800-53 Rev. 5 AC-6",
	}
	objects := NewObjects()
	seen := map[string]bool{}
	decisions := map[accountCheck]string{}
	total := 0
	for id, data := range files {
		total += len(data)
		if total > 1<<20 {
			return nil, accessInput
		}
		out.Inputs[id] = checksum(data)
		if id == "workload.yaml" {
			continue
		}
		doc, err := decodeDocument(data)
		if err != nil {
			return nil, accessInput
		}
		if doc["kind"] == "SubjectAccessReview" && doc["apiVersion"] == "authorization.k8s.io/v1" {
			check, state, err := decision(doc, ns, sa)
			if err != nil || decisions[check] != "" {
				return nil, accessInput
			}
			decisions[check] = state
		} else if addAccessDocument(objects, doc, ns, sa, seen) != nil {
			return nil, accessInput
		}
	}
	account, present := objects.Accounts[out.Account]
	out.Automount, out.ExplicitProjection, err = tokenReview(spec, account, present)
	if err != nil {
		return nil, err
	}
	paths := map[accountCheck][]string{}
	broad := map[accountCheck]bool{}
	for _, binding := range objects.Bindings {
		if !bindsTo(binding, ns, sa) {
			continue
		}
		out.Bindings++
		key := binding.RoleRef.Kind + "//" + binding.RoleRef.Name
		if binding.RoleRef.Kind == "Role" {
			key = "Role/" + ns + "/" + binding.RoleRef.Name
		}
		via := binding.Kind + "/" + binding.Name + " → " + binding.RoleRef.Kind + "/" + binding.RoleRef.Name
		rules, ok := objects.Roles[key]
		if !ok {
			out.Unresolved = append(out.Unresolved, via)
			continue
		}
		for _, check := range accountChecks {
			if check.cluster && binding.Kind != "ClusterRoleBinding" {
				continue
			}
			limited, full := false, false
			for _, rule := range rules {
				if !check.matches(rule) {
					continue
				}
				if len(rule.ResourceNames) == 0 {
					full = true
					break
				}
				limited = true
			}
			if full {
				broad[check] = true
				paths[check] = append(paths[check], via)
			} else if limited {
				paths[check] = append(paths[check], via+" · named objects only")
			}
		}
	}
	slices.Sort(out.Unresolved)
	for _, c := range accountChecks {
		p, obs := paths[c], decisions[c]
		if len(p) == 0 && obs == "" {
			continue
		}
		if p == nil {
			p = []string{}
		}
		slices.Sort(p)
		scope := ns
		if c.cluster {
			scope = "cluster"
		}
		if obs == "" {
			obs = "not supplied"
		}
		// A restricted named grant does not predict the result of a review
		// without a name. Do not treat missing evidence as an explicit denial.
		out.Permissions = append(out.Permissions, AccountPermission{
			Operation: c.label(), Scope: scope, Paths: p, Observation: obs, Disagreement: broad[c] && obs == "denied",
			Impact: c.impact, Correction: c.correction,
		})
	}
	return out, nil
}
