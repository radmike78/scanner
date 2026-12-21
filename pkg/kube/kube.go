// Package kube attaches cluster context to a scanned image: where it runs,
// how it is exposed, and what an attacker who took over the container could
// do next.
//
// The same flaw is harmless in one pod and a breach in another. What decides
// it is outside the image: whether a Service, Ingress or Route makes the pod
// reachable, whether it runs privileged or mounts the node's disk, which
// Secrets it can read, and — the step most tools never take — what its
// service account token lets it do to the rest of the cluster. That last
// link is how one exploited container becomes a cluster compromise.
//
// Krino reads these from objects an administrator exports with kubectl, so it
// needs no access to the cluster to answer the question. With the rbac-read
// grant (deploy/grants/rbac-read) the operator can read them itself.
package kube

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
	"sigs.k8s.io/yaml"
)

const rbacGroup = "rbac.authorization.k8s.io"

// Objects is a parsed set of Kubernetes objects.
type Objects struct {
	objects      int
	policies     []networkPolicy
	Namespaces   []string
	Pods         []Pod
	Workloads    []Workload
	Services     []Service
	Ingresses    []Ingress
	Routes       []Route // OpenShift routes and Gateway API HTTPRoutes
	Accounts     map[string]ServiceAccount
	Roles        map[string][]Rule // "Role/ns/name" or "ClusterRole//name"
	Bindings     []Binding
	RBACProvided bool
}

type meta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

// PodSpec is the part of a pod spec that bears on blast radius.
type PodSpec struct {
	ServiceAccountName           string `json:"serviceAccountName"`
	AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
	HostPID                      bool   `json:"hostPID"`
	HostNetwork                  bool   `json:"hostNetwork"`
	SecurityContext              struct {
		RunAsNonRoot *bool  `json:"runAsNonRoot"`
		RunAsUser    *int64 `json:"runAsUser"`
	} `json:"securityContext"`
	Containers []Container `json:"containers"`
	Volumes    []struct {
		Name     string `json:"name"`
		HostPath *struct {
			Path string `json:"path"`
		} `json:"hostPath"`
		Secret *struct {
			SecretName string `json:"secretName"`
		} `json:"secret"`
		Projected *struct {
			Sources []struct {
				Secret *struct {
					Name string `json:"name"`
				} `json:"secret"`
			} `json:"sources"`
		} `json:"projected"`
	} `json:"volumes"`
}

// Container is one container in a pod spec.
type Container struct {
	Name            string `json:"name"`
	Image           string `json:"image"`
	SecurityContext *struct {
		Privileged   *bool  `json:"privileged"`
		RunAsNonRoot *bool  `json:"runAsNonRoot"`
		RunAsUser    *int64 `json:"runAsUser"`
		Capabilities *struct {
			Add []string `json:"add"`
		} `json:"capabilities"`
	} `json:"securityContext"`
	Env []struct {
		ValueFrom *struct {
			SecretKeyRef *struct {
				Name string `json:"name"`
			} `json:"secretKeyRef"`
		} `json:"valueFrom"`
	} `json:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `json:"name"`
		} `json:"secretRef"`
	} `json:"envFrom"`
}

// Pod is a running pod.
type Pod struct {
	Meta     meta
	Spec     PodSpec
	ImageIDs map[string]string // container name -> image digest it is running
}

// Workload is a controller's pod template, for when pods were not exported.
type Workload struct {
	Kind string
	Meta meta
	// TemplateLabels are what Services select on.
	TemplateLabels map[string]string
	Spec           PodSpec
}

// Service is a Kubernetes Service.
type Service struct {
	Meta     meta
	Type     string
	Selector map[string]string
}

// Ingress names the services an Ingress routes to.
type Ingress struct {
	Meta     meta
	Services []string
}

// Route is an OpenShift Route or a Gateway API HTTPRoute.
type Route struct {
	Kind     string
	Meta     meta
	Services []string
}

// ServiceAccount carries the account-level token setting.
type ServiceAccount struct {
	Automount *bool
}

// Rule is an RBAC rule.
type Rule struct {
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	Verbs         []string `json:"verbs"`
	ResourceNames []string `json:"resourceNames"`
}

// Binding is a RoleBinding or ClusterRoleBinding.
type Binding struct {
	Kind      string
	Name      string
	Namespace string // empty for ClusterRoleBinding
	RoleRef   struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	}
	Subjects []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	}
}

// NewObjects returns an empty set, to be filled with AddObject.
func NewObjects() *Objects {
	return &Objects{Accounts: map[string]ServiceAccount{}, Roles: map[string][]Rule{}}
}

// AddObject adds one object (or a List) in JSON form, as read from the API.
func (o *Objects) AddObject(raw []byte) error { return o.addJSON(raw) }

// LoadFiles reads kubectl output (JSON or YAML, a List or single objects).
func LoadFiles(paths []string) (*Objects, error) {
	o := &Objects{Accounts: map[string]ServiceAccount{}, Roles: map[string][]Rule{}}
	remaining := int64(64 << 20)
	for _, p := range paths {
		raw, err := fileguard.Read(p, remaining, false)
		remaining -= int64(len(raw))
		if remaining < 0 {
			return nil, errors.New("cluster exports exceed 64 MiB")
		}
		if err != nil {
			return nil, err
		}
		if err := o.add(raw); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	return o, nil
}

func (o *Objects) add(raw []byte) error {
	var docs [][]byte
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		docs = [][]byte{raw}
	} else {
		for _, d := range strings.Split(string(raw), "\n---") {
			if strings.TrimSpace(d) == "" {
				continue
			}
			j, err := yaml.YAMLToJSONStrict([]byte(d))
			if err != nil {
				return err
			}
			docs = append(docs, j)
		}
	}
	for _, d := range docs {
		if err := o.addJSON(d); err != nil {
			return err
		}
	}
	return nil
}

func (o *Objects) addJSON(raw []byte) error {
	if len(raw) > 64<<20 || !jsontext.Value(raw).IsValid() {
		return errors.New("invalid, ambiguous or oversized Kubernetes object")
	}
	return o.readObject(raw, 0)
}

func (o *Objects) readObject(raw []byte, depth int) error {
	o.objects++
	if depth > 8 || o.objects > 100000 {
		return errors.New("Kubernetes object limit exceeded")
	}
	var head struct {
		Kind  string            `json:"kind"`
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return err
	}
	if strings.HasSuffix(head.Kind, "List") {
		for _, it := range head.Items {
			if err := o.readObject(it, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return o.object(head.Kind, raw)
}

func (o *Objects) object(kind string, raw []byte) error {
	switch kind {
	case "Namespace":
		var ns struct {
			Metadata meta `json:"metadata"`
		}
		if json.Unmarshal(raw, &ns) != nil || ns.Metadata.Name == "" || ns.Metadata.Namespace != "" {
			return errors.New("invalid Namespace")
		}
		o.Namespaces = append(o.Namespaces, ns.Metadata.Name)
	case "NetworkPolicy":
		return o.addPolicy(raw)
	case "Pod":
		var p struct {
			Metadata meta    `json:"metadata"`
			Spec     PodSpec `json:"spec"`
			Status   struct {
				ContainerStatuses []struct {
					Name    string `json:"name"`
					ImageID string `json:"imageID"`
				} `json:"containerStatuses"`
			} `json:"status"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		pod := Pod{Meta: p.Metadata, Spec: p.Spec, ImageIDs: map[string]string{}}
		for _, cs := range p.Status.ContainerStatuses {
			if _, d, ok := strings.Cut(cs.ImageID, "@"); ok {
				pod.ImageIDs[cs.Name] = d
			} else if strings.HasPrefix(cs.ImageID, "sha256:") {
				pod.ImageIDs[cs.Name] = cs.ImageID
			}
		}
		o.Pods = append(o.Pods, pod)
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		var w struct {
			Metadata meta `json:"metadata"`
			Spec     struct {
				Template struct {
					Metadata meta    `json:"metadata"`
					Spec     PodSpec `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &w); err != nil {
			return err
		}
		o.Workloads = append(o.Workloads, Workload{Kind: kind, Meta: w.Metadata, TemplateLabels: w.Spec.Template.Metadata.Labels, Spec: w.Spec.Template.Spec})
	case "CronJob":
		var w struct {
			Metadata meta `json:"metadata"`
			Spec     struct {
				JobTemplate struct {
					Spec struct {
						Template struct {
							Metadata meta    `json:"metadata"`
							Spec     PodSpec `json:"spec"`
						} `json:"template"`
					} `json:"spec"`
				} `json:"jobTemplate"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &w); err != nil {
			return err
		}
		t := w.Spec.JobTemplate.Spec.Template
		o.Workloads = append(o.Workloads, Workload{Kind: kind, Meta: w.Metadata, TemplateLabels: t.Metadata.Labels, Spec: t.Spec})
	case "Service":
		var s struct {
			Metadata meta `json:"metadata"`
			Spec     struct {
				Type     string            `json:"type"`
				Selector map[string]string `json:"selector"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		o.Services = append(o.Services, Service{Meta: s.Metadata, Type: s.Spec.Type, Selector: s.Spec.Selector})
	case "Ingress":
		var in struct {
			Metadata meta `json:"metadata"`
			Spec     struct {
				DefaultBackend *backend `json:"defaultBackend"`
				Rules          []struct {
					HTTP *struct {
						Paths []struct {
							Backend backend `json:"backend"`
						} `json:"paths"`
					} `json:"http"`
				} `json:"rules"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		ing := Ingress{Meta: in.Metadata}
		if in.Spec.DefaultBackend != nil && in.Spec.DefaultBackend.Service != nil {
			ing.Services = append(ing.Services, in.Spec.DefaultBackend.Service.Name)
		}
		for _, r := range in.Spec.Rules {
			if r.HTTP == nil {
				continue
			}
			for _, p := range r.HTTP.Paths {
				if p.Backend.Service != nil {
					ing.Services = append(ing.Services, p.Backend.Service.Name)
				}
			}
		}
		o.Ingresses = append(o.Ingresses, ing)
	case "Route":
		var r struct {
			Metadata meta `json:"metadata"`
			Spec     struct {
				To struct {
					Kind string `json:"kind"`
					Name string `json:"name"`
				} `json:"to"`
				AlternateBackends []struct {
					Name string `json:"name"`
				} `json:"alternateBackends"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		rt := Route{Kind: "Route", Meta: r.Metadata, Services: []string{r.Spec.To.Name}}
		for _, ab := range r.Spec.AlternateBackends {
			rt.Services = append(rt.Services, ab.Name)
		}
		o.Routes = append(o.Routes, rt)
	case "HTTPRoute":
		var r struct {
			Metadata meta `json:"metadata"`
			Spec     struct {
				Rules []struct {
					BackendRefs []struct {
						Kind string `json:"kind"`
						Name string `json:"name"`
					} `json:"backendRefs"`
				} `json:"rules"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		rt := Route{Kind: "HTTPRoute", Meta: r.Metadata}
		for _, ru := range r.Spec.Rules {
			for _, b := range ru.BackendRefs {
				if b.Kind == "" || b.Kind == "Service" {
					rt.Services = append(rt.Services, b.Name)
				}
			}
		}
		o.Routes = append(o.Routes, rt)
	case "ServiceAccount":
		var sa struct {
			Metadata                     meta  `json:"metadata"`
			AutomountServiceAccountToken *bool `json:"automountServiceAccountToken"`
		}
		if err := json.Unmarshal(raw, &sa); err != nil {
			return err
		}
		o.Accounts[sa.Metadata.Namespace+"/"+sa.Metadata.Name] = ServiceAccount{Automount: sa.AutomountServiceAccountToken}
	case "Role", "ClusterRole":
		var r struct {
			Metadata meta   `json:"metadata"`
			Rules    []Rule `json:"rules"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		ns := r.Metadata.Namespace
		if kind == "ClusterRole" {
			ns = ""
		}
		o.Roles[kind+"/"+ns+"/"+r.Metadata.Name] = r.Rules
		o.RBACProvided = true
	case "RoleBinding", "ClusterRoleBinding":
		var b struct {
			Metadata meta `json:"metadata"`
			RoleRef  struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"roleRef"`
			Subjects []struct {
				Kind      string `json:"kind"`
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"subjects"`
		}
		if err := json.Unmarshal(raw, &b); err != nil {
			return err
		}
		bd := Binding{Kind: kind, Name: b.Metadata.Name, Subjects: b.Subjects}
		if kind == "RoleBinding" {
			bd.Namespace = b.Metadata.Namespace
		}
		bd.RoleRef.Kind, bd.RoleRef.Name = b.RoleRef.Kind, b.RoleRef.Name
		o.Bindings = append(o.Bindings, bd)
		o.RBACProvided = true
	}
	return nil
}

type backend struct {
	Service *struct {
		Name string `json:"name"`
	} `json:"service"`
}

// Attach adds a running-workload asset to the graph for every pod or
// controller running the image asset, with its exposure, hardening and
// identity, and returns how many it attached.
func Attach(g *asset.Graph, img *asset.Asset, o *Objects) int {
	n := 0
	for _, p := range o.Pods {
		for _, c := range p.Spec.Containers {
			if !runs(img, c.Image, p.ImageIDs[c.Name]) {
				continue
			}
			wl := o.workload("Pod", p.Meta, p.Meta.Labels, p.Spec, c, imageRoot(img))
			g.Assets = append(g.Assets, child(img, "Pod", p.Meta, c.Name, wl))
			n++
		}
	}
	// Controllers are used only when no pod of theirs was exported: a pod
	// carries the digest it is actually running, a template only a tag.
	for _, w := range o.Workloads {
		for _, c := range w.Spec.Containers {
			if !runs(img, c.Image, "") || o.hasPodFor(w) {
				continue
			}
			wl := o.workload(w.Kind, w.Meta, w.TemplateLabels, w.Spec, c, imageRoot(img))
			g.Assets = append(g.Assets, child(img, w.Kind, w.Meta, c.Name, wl))
			n++
		}
	}
	return n
}

func child(img *asset.Asset, kind string, m meta, container string, wl *asset.Workload) asset.Asset {
	labels := map[string]string{}
	for k, v := range m.Labels {
		labels[k] = v
	}
	for k, v := range m.Annotations {
		if strings.HasPrefix(k, "krino.dev/") {
			labels[k] = v
		}
	}
	return asset.Asset{
		ID:       asset.NewID(asset.KindRunningContainer, m.Namespace+"/"+kind+"/"+m.Name+"/"+container),
		Kind:     asset.KindRunningContainer,
		Name:     m.Namespace + "/" + m.Name + "/" + container,
		Parents:  []string{img.ID},
		User:     img.User,
		Workload: wl,
		Labels:   labels,
		Source:   asset.Source{Reference: kind + "/" + m.Name},
	}
}

// runs decides whether a container is running the scanned image: by digest
// when the pod reports one, otherwise by reference.
func runs(img *asset.Asset, ref, digest string) bool {
	same := func(d string) bool {
		return d != "" && (d == img.Source.Digest || (img.Source.IndexDigest != "" && d == img.Source.IndexDigest))
	}
	if digest != "" && img.Source.Digest != "" {
		// Runtimes report either the multi-architecture index digest or
		// the platform image's; both are this image.
		return same(digest)
	}
	if _, d, ok := strings.Cut(ref, "@"); ok && img.Source.Digest != "" {
		return same(d)
	}
	return normalizeRef(ref) == normalizeRef(img.Source.Reference) && ref != ""
}

func normalizeRef(r string) string {
	r = strings.TrimPrefix(r, "docker.io/")
	r = strings.TrimPrefix(r, "library/")
	if !strings.Contains(r[strings.LastIndex(r, "/")+1:], ":") && !strings.Contains(r, "@") {
		r += ":latest"
	}
	return r
}

func (o *Objects) hasPodFor(w Workload) bool {
	for _, p := range o.Pods {
		if p.Meta.Namespace == w.Meta.Namespace && selects(w.TemplateLabels, p.Meta.Labels) && len(w.TemplateLabels) > 0 {
			return true
		}
	}
	return false
}

func selects(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// imageRoot reports whether the image runs as root when nothing overrides it.
func imageRoot(img *asset.Asset) bool {
	u, _, _ := strings.Cut(strings.TrimSpace(img.User), ":")
	return u == "" || u == "0" || u == "root"
}

func (o *Objects) workload(kind string, m meta, labels map[string]string, spec PodSpec, c Container, imgRoot bool) *asset.Workload {
	wl := &asset.Workload{
		Namespace: m.Namespace, Kind: kind, Name: m.Name,
		ServiceAccount: orDefault(spec.ServiceAccountName, "default"),
		HostPID:        spec.HostPID, HostNetwork: spec.HostNetwork,
	}
	wl.Exposure = o.exposure(m.Namespace, labels)
	wl.NetworkSelection = o.policyCoverage(m.Namespace, labels)
	if sc := c.SecurityContext; sc != nil {
		wl.Privileged = sc.Privileged != nil && *sc.Privileged
		if sc.Capabilities != nil {
			wl.AddedCapabilities = sc.Capabilities.Add
		}
	}
	nonRoot := spec.SecurityContext.RunAsNonRoot != nil && *spec.SecurityContext.RunAsNonRoot
	uid := spec.SecurityContext.RunAsUser
	if sc := c.SecurityContext; sc != nil {
		if sc.RunAsNonRoot != nil {
			nonRoot = *sc.RunAsNonRoot
		}
		if sc.RunAsUser != nil {
			uid = sc.RunAsUser
		}
	}
	switch {
	case uid != nil:
		wl.RunAsUser = fmt.Sprint(*uid)
		wl.RunAsRoot = *uid == 0
	case nonRoot:
		// The kubelet refuses to start the container as root, so whatever
		// it runs as, it is not root.
		wl.RunAsRoot, wl.RunAsNonRoot = false, true
	default:
		wl.RunAsRoot = imgRoot
	}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			wl.HostPath = append(wl.HostPath, v.HostPath.Path)
		}
		if v.Secret != nil {
			wl.Secrets = appendUnique(wl.Secrets, v.Secret.SecretName)
		}
		if v.Projected != nil {
			for _, s := range v.Projected.Sources {
				if s.Secret != nil {
					wl.Secrets = appendUnique(wl.Secrets, s.Secret.Name)
				}
			}
		}
	}
	for _, e := range c.Env {
		if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			wl.Secrets = appendUnique(wl.Secrets, e.ValueFrom.SecretKeyRef.Name)
		}
	}
	for _, e := range c.EnvFrom {
		if e.SecretRef != nil {
			wl.Secrets = appendUnique(wl.Secrets, e.SecretRef.Name)
		}
	}
	wl.Identity = o.identity(m.Namespace, wl.ServiceAccount, spec)
	return wl
}

// exposure is the most exposed path to pods with these labels.
func (o *Objects) exposure(ns string, labels map[string]string) asset.Exposure {
	best := asset.ExposureNone
	rank := map[asset.Exposure]int{asset.ExposureNone: 1, asset.ExposureLocal: 2, asset.ExposureCluster: 3, asset.ExposureInternet: 4}
	bump := func(e asset.Exposure) {
		if rank[e] > rank[best] {
			best = e
		}
	}
	for _, s := range o.Services {
		if s.Meta.Namespace != ns || !selects(s.Selector, labels) {
			continue
		}
		switch s.Type {
		case "LoadBalancer":
			bump(asset.ExposureInternet)
		default:
			// NodePort is reachable on every node's address: cluster-wide at
			// least, and internet-facing if the nodes are. Without the node
			// network, cluster is what can be said.
			bump(asset.ExposureCluster)
		}
		for _, in := range o.Ingresses {
			if in.Meta.Namespace == ns && contains(in.Services, s.Meta.Name) {
				bump(asset.ExposureInternet)
			}
		}
		for _, r := range o.Routes {
			if r.Meta.Namespace == ns && contains(r.Services, s.Meta.Name) {
				bump(asset.ExposureInternet)
			}
		}
	}
	return best
}

// identity resolves what the pod's service account can do.
func (o *Objects) identity(ns, sa string, spec PodSpec) *asset.Identity {
	id := &asset.Identity{ServiceAccount: ns + "/" + sa, Known: o.RBACProvided, TokenMounted: true}
	if acct, ok := o.Accounts[ns+"/"+sa]; ok && acct.Automount != nil {
		id.TokenMounted = *acct.Automount
	}
	if spec.AutomountServiceAccountToken != nil {
		id.TokenMounted = *spec.AutomountServiceAccountToken
	}
	if !o.RBACProvided {
		return id
	}
	for _, b := range o.Bindings {
		if !bindsTo(b, ns, sa) {
			continue
		}
		key := b.RoleRef.Kind + "//" + b.RoleRef.Name
		if b.RoleRef.Kind == "Role" {
			key = "Role/" + b.Namespace + "/" + b.RoleRef.Name
		}
		rules, ok := o.Roles[key]
		via := b.Kind + "/" + b.Name + " → " + b.RoleRef.Kind + "/" + b.RoleRef.Name
		if !ok {
			if b.RoleRef.Kind == "ClusterRole" && b.RoleRef.Name == "cluster-admin" && b.Namespace == "" {
				id.Risks = append(id.Risks, "may have full control of the cluster if the missing cluster-admin role has its default rules")
			} else {
				id.Risks = append(id.Risks, "is bound to "+b.RoleRef.Kind+"/"+b.RoleRef.Name+", which was not in the exported objects, so its permissions are unknown")
			}
			continue
		}
		for _, r := range rules {
			g := asset.Grant{Namespace: b.Namespace, Verbs: r.Verbs, Resources: qualified(r), Via: via}
			id.Grants = append(id.Grants, g)
			id.Risks = append(id.Risks, risks(r, b.Namespace)...)
		}
	}
	id.Risks = dedupe(id.Risks)
	return id
}

func bindsTo(b Binding, ns, sa string) bool {
	for _, s := range b.Subjects {
		switch s.Kind {
		case "ServiceAccount":
			if s.Name == sa && (s.Namespace == ns || s.Namespace == "" && b.Namespace == ns) {
				return true
			}
		case "User":
			if s.Name == "system:serviceaccount:"+ns+":"+sa {
				return true
			}
		case "Group":
			if s.Name == "system:serviceaccounts" || s.Name == "system:serviceaccounts:"+ns || s.Name == "system:authenticated" {
				return true
			}
		}
	}
	return false
}

func qualified(r Rule) []string {
	var out []string
	for _, res := range r.Resources {
		if len(r.ResourceNames) > 0 {
			out = append(out, res+"/"+strings.Join(r.ResourceNames, ","))
		} else {
			out = append(out, res)
		}
	}
	return out
}

// risks states, in plain words, what a rule lets an attacker holding the
// token do. Only the grants that move an attacker forward are named.
func risks(r Rule, ns string) []string {
	where := "in namespace " + ns
	if ns == "" {
		where = "in every namespace"
	}
	has := func(list []string, want ...string) bool {
		for _, x := range list {
			if x == "*" {
				return true
			}
			for _, w := range want {
				if x == w {
					return true
				}
			}
		}
		return false
	}
	named := len(r.ResourceNames) > 0
	var out []string
	if has(r.APIGroups, "*") && has(r.Resources, "*") && has(r.Verbs, "*") && !named {
		if ns == "" {
			return []string{"has full control of the cluster (wildcard permissions on every resource)"}
		}
		return []string{"has full control of namespace " + ns + " (wildcard permissions)"}
	}
	if has(r.APIGroups, "") && has(r.Resources, "secrets") && has(r.Verbs, "get", "list", "watch") {
		if named {
			out = append(out, "can read the Secret(s) "+strings.Join(r.ResourceNames, ", ")+" "+where)
		} else if has(r.Verbs, "list", "watch") {
			out = append(out, "can read every Secret "+where)
		} else {
			out = append(out, "can read any Secret "+where+" whose name it knows")
		}
	}
	if (has(r.APIGroups, "") && has(r.Resources, "pods") ||
		has(r.APIGroups, "apps") && has(r.Resources, "deployments", "daemonsets", "statefulsets", "replicasets") ||
		has(r.APIGroups, "batch") && has(r.Resources, "jobs", "cronjobs")) && (!named && has(r.Verbs, "create") || has(r.Verbs, "update", "patch")) {
		out = append(out, "can start or change workloads "+where+", subject to object restrictions and admission controls")
	}
	if has(r.APIGroups, "") && has(r.Resources, "pods/exec", "pods/attach", "*/exec", "*/attach") && has(r.Verbs, "create", "get") {
		out = append(out, "can request interactive pod access "+where)
	}
	if has(r.APIGroups, rbacGroup) && (has(r.Resources, "roles", "rolebindings") || ns == "" && has(r.Resources, "clusterroles", "clusterrolebindings")) && (!named && has(r.Verbs, "create") || has(r.Verbs, "update", "patch", "bind", "escalate")) {
		out = append(out, "has role-management access subject to privilege checks "+where)
	}
	if has(r.APIGroups, "") && (has(r.Resources, "serviceaccounts") || ns == "" && has(r.Resources, "users", "groups")) && has(r.Verbs, "impersonate") {
		out = append(out, "can impersonate other users or service accounts")
	}
	if has(r.APIGroups, "") && has(r.Resources, "serviceaccounts/token", "*/token") && has(r.Verbs, "create") {
		out = append(out, "can request service account tokens "+where)
	}
	if ns == "" && has(r.APIGroups, "") && has(r.Resources, "nodes/proxy", "*/proxy") && has(r.Verbs, "get", "create") {
		out = append(out, "can reach the kubelet API on nodes, which is usually a route to taking over the node")
	}
	if has(r.APIGroups, "") && has(r.Resources, "configmaps") && (!named && has(r.Verbs, "create") || has(r.Verbs, "update", "patch")) {
		out = append(out, "can change ConfigMaps "+where+", which other workloads read as configuration")
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func contains(in []string, s string) bool {
	for _, x := range in {
		if x == s {
			return true
		}
	}
	return false
}

func appendUnique(in []string, s string) []string {
	if s == "" || contains(in, s) {
		return in
	}
	return append(in, s)
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
