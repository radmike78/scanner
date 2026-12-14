package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// BreakGlass requests a group-authorized exception. Its value is the reason, which is recorded in the API
// server's audit log and returned as a warning.
const BreakGlass = "krino.dev/break-glass"

// Webhook answers Kubernetes AdmissionReview requests.
type Webhook struct {
	BreakGlassGroup string
	Index           *Index
	Policy          Policy
	Resolver        Resolver
	// Exempt namespaces are admitted without checks (kube-system, the
	// webhook's own namespace). The webhook configuration should exclude
	// them too, so the API server does not call out for them at all.
	Exempt map[string]bool
	// CheckOwnedPods also checks pods a controller created. Always on during enforcement. Off by default in audit mode:
	// the controller's template was checked when it was created or its
	// images changed, and re-checking its pods would let a CVE published
	// later block a scale-up or a node drain of something already running.
	CheckOwnedPods bool
	Log            io.Writer
	Now            func() time.Time
}

// Resolver turns an image reference into the digest it points at.
type Resolver interface {
	Resolve(ctx context.Context, image string) (string, error)
}

// RegistryResolver resolves tags against their registries, with a
// timeout, caching answers for a few minutes.
type RegistryResolver struct {
	Keychain authn.Keychain
	Timeout  time.Duration
	TTL      time.Duration

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	digest string
	err    error
	at     time.Time
}

// Resolve returns the digest of an image reference. A reference already
// naming a digest is not looked up.
func (r *RegistryResolver) Resolve(ctx context.Context, image string) (string, error) {
	ref, err := name.ParseReference(image)
	if err != nil {
		return "", err
	}
	if d, ok := ref.(name.Digest); ok {
		return d.DigestStr(), nil
	}
	key := ref.Name()
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]cached{}
	}
	ttl := r.TTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	if c, ok := r.cache[key]; ok && time.Since(c.at) < ttl {
		r.mu.Unlock()
		return c.digest, c.err
	}
	r.mu.Unlock()
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	kc := r.Keychain
	if kc == nil {
		kc = authn.DefaultKeychain
	}
	desc, err := remote.Head(ref, remote.WithContext(ctx), remote.WithAuthFromKeychain(kc))
	c := cached{at: time.Now()}
	if err != nil {
		c.err = err
	} else {
		c.digest = desc.Digest.String()
	}
	r.mu.Lock()
	if len(r.cache) >= 4096 {
		clear(r.cache)
	}
	r.cache[key] = c
	r.mu.Unlock()
	return c.digest, c.err
}

// The AdmissionReview shapes this webhook reads and writes
// (admission.k8s.io/v1).
type review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *request  `json:"request,omitempty"`
	Response   *response `json:"response,omitempty"`
}

type request struct {
	UserInfo struct {
		Groups []string `json:"groups"`
	} `json:"userInfo"`
	UID  string `json:"uid"`
	Kind struct {
		Group, Version, Kind string
	} `json:"kind"`
	Namespace string          `json:"namespace"`
	Name      string          `json:"name"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
	OldObject json.RawMessage `json:"oldObject"`
	DryRun    bool            `json:"dryRun"`
}

type response struct {
	UID              string            `json:"uid"`
	Allowed          bool              `json:"allowed"`
	Status           *status           `json:"status,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeHTTP handles POST /validate.
func (w *Webhook) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST an AdmissionReview", http.StatusMethodNotAllowed)
		return
	}
	var in review
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 8<<20))
	if err != nil || json.Unmarshal(body, &in) != nil || in.APIVersion != "admission.k8s.io/v1" || in.Kind != "AdmissionReview" || in.Response != nil || in.Request == nil || in.Request.UID == "" {
		http.Error(rw, "not an AdmissionReview", http.StatusBadRequest)
		return
	}
	resp := w.Review(r.Context(), in.Request)
	rw.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(rw).Encode(review{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp}); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// object is the part of a workload this webhook reads.
type object struct {
	Metadata struct {
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Controller *bool `json:"controller"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec json.RawMessage `json:"spec"`
}

type podSpec struct {
	Containers          []struct{ Image string } `json:"containers"`
	InitContainers      []struct{ Image string } `json:"initContainers"`
	EphemeralContainers []struct{ Image string } `json:"ephemeralContainers"`
}

// images returns the images of an object's pod spec, wherever the kind
// keeps it, and the annotations that apply (the object's, then the pod
// template's).
func images(kind string, raw json.RawMessage) (imgs []string, annotations map[string]string, owned bool, err error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil, false, nil
	}
	var o object
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, nil, false, err
	}
	annotations = map[string]string{}
	for k, v := range o.Metadata.Annotations {
		annotations[k] = v
	}
	for _, ref := range o.Metadata.OwnerReferences {
		if ref.Controller != nil && *ref.Controller {
			owned = true
		}
	}
	var spec json.RawMessage
	switch kind {
	case "Pod":
		spec = o.Spec
	case "CronJob":
		var s struct {
			JobTemplate struct {
				Spec struct {
					Template object `json:"template"`
				} `json:"spec"`
			} `json:"jobTemplate"`
		}
		if err := json.Unmarshal(o.Spec, &s); err != nil {
			return nil, nil, owned, err
		}
		for k, v := range s.JobTemplate.Spec.Template.Metadata.Annotations {
			annotations[k] = v
		}
		spec = s.JobTemplate.Spec.Template.Spec
	default: // Deployment, ReplicaSet, StatefulSet, DaemonSet, Job, ReplicationController
		var s struct {
			Template object `json:"template"`
		}
		if err := json.Unmarshal(o.Spec, &s); err != nil {
			return nil, nil, owned, err
		}
		for k, v := range s.Template.Metadata.Annotations {
			annotations[k] = v
		}
		spec = s.Template.Spec
	}
	var ps podSpec
	if len(spec) > 0 {
		if err := json.Unmarshal(spec, &ps); err != nil {
			return nil, nil, owned, err
		}
	}
	seen := map[string]bool{}
	for _, list := range [][]struct{ Image string }{ps.InitContainers, ps.Containers, ps.EphemeralContainers} {
		for _, c := range list {
			if c.Image != "" && !seen[c.Image] {
				seen[c.Image] = true
				imgs = append(imgs, c.Image)
			}
		}
	}
	return imgs, annotations, owned, nil
}

// Review decides one admission request.
func (w *Webhook) Review(ctx context.Context, req *request) *response {
	resp := &response{UID: req.UID, Allowed: true}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	logf := func(format string, args ...any) {
		if w.Log != nil {
			fmt.Fprintf(w.Log, "%s %s %s/%s %s: ", now().UTC().Format(time.RFC3339), req.Operation, req.Namespace, req.Name, req.Kind.Kind)
			fmt.Fprintf(w.Log, format+"\n", args...)
		}
	}
	if w.Exempt[req.Namespace] {
		return resp
	}
	imgs, ann, owned, err := images(req.Kind.Kind, req.Object)
	if err != nil {
		if w.Policy.Enforce {
			resp.Allowed = false
			resp.Status = &status{Code: http.StatusBadRequest, Message: "Cannot evaluate workload images"}
		} else {
			resp.Warnings = []string{"krino: could not evaluate workload images"}
		}
		return resp
	}
	if req.Kind.Kind == "Pod" && owned && !w.CheckOwnedPods && !w.Policy.Enforce {
		return resp
	}
	if req.Operation == "UPDATE" {
		// Only images the update introduces: scaling or relabelling an
		// existing workload is not a new deployment of its images.
		old, _, _, _ := images(req.Kind.Kind, req.OldObject)
		had := map[string]bool{}
		for _, i := range old {
			had[i] = true
		}
		var changed []string
		for _, i := range imgs {
			if !had[i] {
				changed = append(changed, i)
			}
		}
		imgs = changed
	}
	if len(imgs) == 0 {
		return resp
	}

	var refused, warned []string
	for _, img := range imgs {
		digest, err := w.Resolver.Resolve(ctx, img)
		var v Verdict
		if err != nil {
			v = Evaluate(img, "", nil, w.Policy, now())
			v.Reasons = []string{"its digest could not be resolved, so its scan cannot be found"}
		} else {
			v = Evaluate(img, digest, w.Index.Lookup(digest), w.Policy, now())
		}
		msg := img + ": " + strings.Join(v.Reasons, "; ")
		switch v.Decision {
		case Deny:
			refused = append(refused, msg)
		case Warn:
			warned = append(warned, msg)
		}
	}
	authorized := w.BreakGlassGroup != "" && slices.Contains(req.UserInfo.Groups, w.BreakGlassGroup)
	if reason := strings.TrimSpace(ann[BreakGlass]); authorized && reason != "" && len(reason) <= 256 && strings.IndexFunc(reason, unicode.IsControl) < 0 && (len(refused) > 0 || len(warned) > 0) {
		resp.AuditAnnotations = map[string]string{"break-glass": reason, "would-refuse": strings.Join(append(refused, warned...), " | ")}
		resp.Warnings = append(resp.Warnings, "krino: admitted under break-glass ("+reason+"); recorded in the audit log")
		logf("break-glass %q: %s", reason, strings.Join(append(refused, warned...), " | "))
		return resp
	}
	for _, m := range warned {
		resp.Warnings = append(resp.Warnings, "krino: "+m)
	}
	if len(refused) > 0 {
		sort.Strings(refused)
		resp.Allowed = false
		msg := "krino refused " + strings.Join(refused, " | ") + ". Fix the image or contact a policy administrator."
		if authorized {
			msg += " For an emergency, supply a reason in " + BreakGlass + "."
		}
		resp.Status = &status{Code: http.StatusForbidden, Message: msg}
		logf("refused: %s", strings.Join(refused, " | "))
		return resp
	}
	if len(warned) > 0 {
		resp.AuditAnnotations = map[string]string{"warnings": strings.Join(warned, " | ")}
		logf("admitted with warnings: %s", strings.Join(warned, " | "))
	}
	return resp
}
