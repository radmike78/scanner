package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"time"
)

type deploymentState struct {
	doc          map[string]any
	meta         map[string]any
	spec         map[string]any
	uid, version string
	generation   int64
}

func count(obj map[string]any, key string) int64 {
	n, ok := obj[key].(json.Number)
	if !ok {
		return -1
	}
	i, err := n.Int64()
	if err != nil {
		return -1
	}
	return i
}

func deployment(raw []byte, a RolloutAuthority) (deploymentState, error) {
	var d deploymentState
	if len(raw) > 256<<10 || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return d, trialDenied
	}
	doc, err := Manifest(raw)
	if err != nil || doc["kind"] != "Deployment" {
		return d, trialDenied
	}
	meta, _ := doc["metadata"].(map[string]any)
	labels, _ := meta["labels"].(map[string]any)
	spec, _ := doc["spec"].(map[string]any)
	uid, _ := meta["uid"].(string)
	version, _ := meta["resourceVersion"].(string)
	generation := count(meta, "generation")
	if meta["name"] != a.Deployment || meta["namespace"] != a.namespace() || labels["krino.dev/disposable"] != "true" ||
		meta["deletionTimestamp"] != nil || meta["ownerReferences"] != nil || uid == "" || version == "" || generation <= 0 || generation > 1<<52 ||
		count(spec, "replicas") != 1 || spec["paused"] == true {
		return d, trialDenied
	}
	return deploymentState{doc, meta, spec, uid, version, generation}, nil
}

func rolloutPair(a RolloutAuthority, q RolloutRequest) (deploymentState, deploymentState, error) {
	var empty deploymentState
	if !a.valid() || q.Review.Digest == "" {
		return empty, empty, trialDenied
	}
	baseline, err := deployment(q.Original, a)
	if err != nil {
		return empty, empty, trialDenied
	}
	rendered, err := RenderCandidate(q.Original, q.Review)
	if err != nil {
		return empty, empty, trialDenied
	}
	next, err := deployment(rendered, a)
	if err != nil || reflect.DeepEqual(next.spec, baseline.spec) {
		return empty, empty, trialDenied
	}
	// Only a pre-existing, isolated, single-replica canary is eligible.
	// Admission policy and namespace isolation remain mandatory on the lab.
	for i, d := range []deploymentState{baseline, next} {
		pod, err := PodTemplate(d.doc)
		if err != nil || pod["hostNetwork"] == true || pod["hostPID"] == true || pod["hostIPC"] == true || pod["automountServiceAccountToken"] != false ||
			pod["initContainers"] != nil || pod["ephemeralContainers"] != nil || pod["volumes"] != nil || len(pod["containers"].([]any)) != 1 {
			return empty, empty, trialDenied
		}
		item, _, err := selectContainer(d.doc, pod, q.Review.Container)
		sc, _ := item["securityContext"].(map[string]any)
		parent, _ := pod["securityContext"].(map[string]any)
		system, _ := pod["os"].(map[string]any)
		caps, _ := sc["capabilities"].(map[string]any)
		dropped, _ := caps["drop"].([]any)
		added, _ := caps["add"].([]any)
		profile, _ := sc["seccompProfile"].(map[string]any)
		if profile == nil {
			profile, _ = parent["seccompProfile"].(map[string]any)
		}
		resources, _ := item["resources"].(map[string]any)
		limits, _ := resources["limits"].(map[string]any)
		if (system != nil && system["name"] != "linux") || count(parent, "runAsUser") == 0 ||
			len(dropped) != 1 || dropped[0] != "ALL" || len(added) > 0 || limits["cpu"] == nil || limits["memory"] == nil ||
			(profile["type"] != "RuntimeDefault" && profile["type"] != "Localhost") {
			return empty, empty, trialDenied
		}
		if image, ok := item["image"].(string); !ok || i == 0 && strings.HasSuffix(image, "@"+q.Review.Digest) {
			return empty, empty, trialDenied
		}
		ready, _ := item["readinessProbe"].(map[string]any)
		live, _ := item["livenessProbe"].(map[string]any)
		if err != nil || len(ready) == 0 || len(live) == 0 || sc["privileged"] == true || sc["allowPrivilegeEscalation"] != false ||
			sc["runAsNonRoot"] != true || count(sc, "runAsUser") == 0 || item["envFrom"] != nil || item["env"] != nil {
			return empty, empty, trialDenied
		}
	}
	return baseline, next, nil
}

type rolloutClient struct {
	appCA      *x509.CertPool
	http       *http.Client
	a          RolloutAuthority
	url, token string
	start, end deploymentState
	review     ChangeReview
	until      time.Time
}

var bearerPattern = regexp.MustCompile(`^[a-zA-Z0-9._~-]+$`)

func newRolloutClient(cfg RolloutConfig, q RolloutRequest) (*rolloutClient, error) {
	a := cfg.Authority
	start, end, err := rolloutPair(a, q)
	pool := x509.NewCertPool()
	if err != nil || len(cfg.CA) > 65536 || !pool.AppendCertsFromPEM(cfg.CA) || len(cfg.Token) > 8192 || !bearerPattern.MatchString(cfg.Token) {
		return nil, trialDenied
	}
	transport := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16384, TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || checksum(state.PeerCertificates[0].Raw) != a.Certificate {
				return trialDenied
			}
			return nil
		},
	}}
	h := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	endpoint := a.Server + "/apis/apps/v1/namespaces/" + a.namespace() + "/deployments/" + a.Deployment
	trust, err := applicationTrust(cfg)
	if err != nil {
		return nil, trialDenied
	}
	return &rolloutClient{trust, h, a, endpoint, cfg.Token, start, end, q.Review, time.Unix(q.Expires, 0)}, nil
}

func (c *rolloutClient) request(ctx context.Context, patch []byte, dry bool) (deploymentState, error) {
	var empty deploymentState
	method, url := http.MethodGet, c.url
	if patch != nil {
		method = http.MethodPatch
		url += "?fieldValidation=Strict"
		if dry {
			url += "&dryRun=All"
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(patch))
	if err != nil || !time.Now().Before(c.until) {
		return empty, trialDenied
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if patch != nil {
		req.Header.Set("Content-Type", "application/json-patch+json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return empty, trialFailed
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return empty, trialFailed
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (256<<10)+1))
	if err != nil {
		return empty, trialFailed
	}
	return deployment(raw, c.a)
}

// A triggered rollout may move resourceVersion and the revision annotation.
// Other annotations, labels, the full spec and the expected generation must
// remain bound to the approval throughout the trial.
func annotations(d deploymentState) map[string]any {
	a, _ := d.meta["annotations"].(map[string]any)
	out := map[string]any{}
	for k, v := range a {
		if k != "deployment.kubernetes.io/revision" {
			out[k] = v
		}
	}
	return out
}

func (d deploymentState) matches(target deploymentState, generation int64) bool {
	return d.uid == target.uid && d.generation == generation && reflect.DeepEqual(d.spec, target.spec) && reflect.DeepEqual(d.meta["labels"], target.meta["labels"]) && reflect.DeepEqual(annotations(d), annotations(target))
}

func (d deploymentState) health() (ready, failed bool) {
	status, _ := d.doc["status"].(map[string]any)
	if count(status, "observedGeneration") != d.generation {
		return false, false
	}
	conditions, _ := status["conditions"].([]any)
	available, progressing := false, false
	for _, raw := range conditions {
		row, _ := raw.(map[string]any)
		switch row["type"] {
		case "Available":
			available = row["status"] == "True"
		case "Progressing":
			if row["status"] == "False" {
				return false, true
			}
			progressing = row["status"] == "True" && row["reason"] == "NewReplicaSetAvailable"
		case "ReplicaFailure":
			if row["status"] == "True" {
				return false, true
			}
		}
	}
	_, unavailable := status["unavailableReplicas"]
	return available && progressing && count(status, "replicas") == 1 && count(status, "readyReplicas") == 1 && count(status, "availableReplicas") == 1 && count(status, "updatedReplicas") == 1 && (!unavailable || count(status, "unavailableReplicas") == 0), false
}

func (c *rolloutClient) wait(ctx context.Context, target deploymentState, generation int64) bool {
	for {
		d, err := c.request(ctx, nil, false)
		if err != nil || !d.matches(target, generation) {
			return false
		}
		ready, failed := d.health()
		if ready || failed {
			return ready
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}

// Both submissions use identical bytes including server-side fences. If the
// dry run admits anything else or a concurrent writer intervenes, fail closed.
func (c *rolloutClient) transition(ctx context.Context, from, to deploymentState, ops []PatchOperation, dry *bool, guard bool) bool {
	patch := []PatchOperation{
		{"test", "/metadata/uid", from.uid},
		{"test", "/metadata/resourceVersion", from.version},
		{"test", "/metadata/generation", from.generation},
	}
	body, err := json.Marshal(append(patch, ops...))
	if err != nil {
		return false
	}
	next := from.generation + 1
	result, err := c.request(ctx, body, true)
	if err != nil || !result.matches(to, next) || ctx.Err() != nil {
		return false
	}
	// Recovery must remain available after policy drift. Never broaden
	// the worker's write scope to attempt a repair of a related object.
	if guard && !c.related(ctx) {
		return false
	}
	*dry = true
	result, err = c.request(ctx, body, false)
	return err == nil && result.matches(to, next) && result.version != from.version && c.wait(ctx, to, next)
}

func (c *rolloutClient) execute(ctx context.Context, result *RolloutResult) {
	defer func() { result.State = result.disposition() }()
	stage, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	d, err := c.request(stage, nil, false)
	if err != nil || d.version != c.start.version || !d.matches(c.start, c.start.generation) {
		return
	}
	if ready, _ := d.health(); !ready {
		return
	}
	if c.a.Check != nil {
		result.BaselineChecked = c.applicationCheck(stage, c.a.Check.Baseline)
		if !result.BaselineChecked {
			return
		}
	}
	if len(c.a.Related) > 0 {
		result.BeforeRelated = c.related(stage)
		if !result.BeforeRelated {
			return
		}
	}
	result.Healthy = c.transition(stage, d, c.end, c.review.Patch, &result.DryRun, true)
	if result.Healthy && c.a.Check != nil {
		result.CandidateChecked = c.applicationCheck(stage, c.a.Check.Candidate)
		result.Healthy = result.CandidateChecked
	}
	if result.Healthy && len(c.a.Related) > 0 {
		result.AfterRelated = c.related(stage)
	}
	result.Attempted = result.DryRun
	if !result.Attempted {
		return
	}
	// A timed-out write may have committed. Re-read before recovery, never
	// overwrite unexpected state, and retain a bounded recovery allowance
	// even if the requesting session was cancelled.
	recoverCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer stop()
	current, err := c.request(recoverCtx, nil, false)
	if err != nil || !current.matches(c.end, d.generation+1) {
		return
	}
	result.Recovered = c.transition(recoverCtx, current, c.start, c.review.RollbackPatch, &result.RecoveryDryRun, false)
	if result.Recovered && c.a.Check != nil {
		result.RestoreChecked = c.applicationCheck(recoverCtx, c.a.Check.Baseline)
		result.Recovered = result.RestoreChecked
	}
	if result.Recovered && len(c.a.Related) > 0 {
		result.RestoredRelated = c.related(recoverCtx)
	}
}
