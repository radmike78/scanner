package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/contentscan"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/modelfile"
	"github.com/radmike78/scanner/pkg/reeval"
)

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// record is a stored scan of one image with the given findings.
func record(digest string, fs ...finding.Finding) *reeval.Record {
	a := asset.Asset{ID: "container_image:" + digest, Kind: asset.KindContainerImage, Source: asset.Source{Digest: digest, IndexDigest: digest + "-index"}}
	for i := range fs {
		fs[i].Asset = a.ID
		fs[i].Category = finding.CategoryVulnerability
	}
	return &reeval.Record{Asset: a, Findings: fs, MatchedAt: t0.Add(-time.Hour)}
}

// withFacts is a stored scan with no findings and these facts about the image.
func withFacts(f asset.Facts) *reeval.Record {
	r := record("sha256:facts")
	r.Asset.Facts = &f
	return r
}

// exploited is a finding the planner always acts on: listed in CISA KEV.
func exploited(cve string) finding.Finding {
	return finding.Finding{ID: cve, RuleID: cve, Severity: finding.SeverityCritical, FixState: finding.FixStateFixed, FixedVersion: "2.0",
		Package: &finding.PackageRef{Name: "openssl", Version: "1.0", Type: "deb"}, Threat: finding.Threat{KEV: true}}
}

func TestEvaluate(t *testing.T) {
	enforce := DefaultPolicy()
	enforce.Enforce = true
	clean := record("sha256:clean")
	bad := record("sha256:bad", exploited("CVE-2024-3094"))

	cases := []struct {
		name string
		rec  *reeval.Record
		p    Policy
		want Decision
		why  string
	}{
		{"clean", clean, enforce, Allow, ""},
		{"act now, enforcing", bad, enforce, Deny, "CVE-2024-3094 in openssl 1.0 (fixed in 2.0)"},
		{"act now, auditing", bad, DefaultPolicy(), Warn, "to act on now"},
		{"unscanned, enforcing", nil, enforce, Deny, "not the same as none"},
		{"unscanned allowed", nil, Policy{Enforce: true, Unscanned: "allow"}, Allow, ""},
		{"block on none", bad, Policy{Enforce: true, BlockOn: "none"}, Allow, ""},
		// Not CVEs, and both reasons not to run an image.
		{"a credential in the image", withFacts(asset.Facts{Secrets: []contentscan.Hit{{Kind: contentscan.Secret, What: "a private key", Path: "/root/.ssh/id_rsa", Confidence: contentscan.Confirmed}}}), enforce, Deny, "1 credential(s) stored in the image"},
		{"a credential, auditing", withFacts(asset.Facts{Secrets: []contentscan.Hit{{Kind: contentscan.Secret, Confidence: contentscan.Confirmed}}}), DefaultPolicy(), Warn, "readable by anyone who can pull it"},
		{"something that only reads like a password", withFacts(asset.Facts{Secrets: []contentscan.Hit{{Kind: contentscan.Secret, Confidence: contentscan.Likely}}}), enforce, Allow, ""},
		{"a sign of harm", withFacts(asset.Facts{Suspicious: []contentscan.Hit{{Kind: contentscan.Suspicious, What: "the address of a cryptocurrency mining pool", Path: "/opt/x/config.json", Confidence: contentscan.Confirmed}}}), enforce, Deny, "mining pool in /opt/x/config.json"},
		// AI model files: what would run commands is refused, and so is what
		// could run code and was not read, unless the policy says otherwise.
		{"a model file that runs commands", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/bad.pkl", Risk: modelfile.RunsCommands, Inspected: true}}}), enforce, Deny, "would run commands when loaded: models/bad.pkl"},
		{"a model file that was read and is clean", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/ok.pkl", Risk: modelfile.CanRunCode, Inspected: true}}}), enforce, Allow, ""},
		{"a model file that cannot carry code", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/ok.safetensors", Risk: modelfile.DataOnly}}}), enforce, Allow, ""},
		{"a model file that could not be read", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/big.pt", Risk: modelfile.CanRunCode}}}), enforce, Deny, "could not be read, so what they would do is not known: models/big.pt"},
		{"the same, auditing", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/big.pt", Risk: modelfile.CanRunCode}}}), DefaultPolicy(), Warn, "could not be read"},
		{"the same, when the policy only warns", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/big.pt", Risk: modelfile.CanRunCode}}}), Policy{Enforce: true, BlockOn: "act", UnreadModels: "warn"}, Warn, "could not be read"},
		{"the same, when the policy allows it", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/big.pt", Risk: modelfile.CanRunCode}}}), Policy{Enforce: true, BlockOn: "act", UnreadModels: "allow"}, Allow, ""},
		{"a policy written before the option existed", withFacts(asset.Facts{Models: []modelfile.File{{Path: "models/big.pt", Risk: modelfile.CanRunCode}}}), Policy{Enforce: true, BlockOn: "act"}, Deny, "could not be read"},
		{"a model file changed since it was signed", withFacts(asset.Facts{
			Models:          []modelfile.File{{Path: "models/m.safetensors", Risk: modelfile.DataOnly, SHA256: strings.Repeat("a", 64)}},
			ModelSignatures: []modelfile.Signature{{Path: "models/model.sig", Method: "files", Resources: []modelfile.Resource{{Name: "m.safetensors", Algorithm: "sha256", Digest: strings.Repeat("b", 64)}}}},
		}), enforce, Deny, "differ from what the signature"},
		{"a credential, never refusing on findings", withFacts(asset.Facts{Secrets: []contentscan.Hit{{Kind: contentscan.Secret, Confidence: contentscan.Confirmed}}}), Policy{Enforce: true, BlockOn: "none"}, Allow, ""},
	}
	for _, c := range cases {
		v := Evaluate("img", "d", c.rec, c.p, t0)
		if v.Decision != c.want || !strings.Contains(strings.Join(v.Reasons, ";"), c.why) {
			t.Errorf("%s: %s %v", c.name, v.Decision, v.Reasons)
		}
	}
	// A result older than the policy allows is not trusted.
	old := record("sha256:old")
	old.MatchedAt = t0.Add(-30 * 24 * time.Hour)
	if v := Evaluate("img", "d", old, enforce, t0); v.Decision != Deny || !strings.Contains(v.Reasons[0], "krino reeval") {
		t.Errorf("stale: %+v", v)
	}
}

type fakeResolver map[string]string

func (f fakeResolver) Resolve(_ context.Context, image string) (string, error) {
	if d, ok := f[image]; ok {
		return d, nil
	}
	return "", errors.New("MANIFEST_UNKNOWN")
}

func call(t *testing.T, w *Webhook, kind, op, ns string, obj, old string) response {
	t.Helper()
	if old == "" {
		old = "null"
	}
	body, _ := json.Marshal(map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": map[string]any{
		"userInfo": map[string]any{"groups": []string{"responders"}}, "uid": "u1", "kind": map[string]string{"group": "apps", "version": "v1", "kind": kind}, "operation": op,
		"namespace": ns, "name": "x", "object": json.RawMessage(obj), "oldObject": json.RawMessage(old)}})
	rec := httptest.NewRecorder()
	w.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body)))
	var out review
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Response == nil {
		t.Fatalf("%s: %v", rec.Body.String(), err)
	}
	if out.Response.UID != "u1" {
		t.Fatalf("uid %q", out.Response.UID)
	}
	return *out.Response
}

func deployment(image string, annotations string) string {
	return `{"metadata":{"annotations":{` + annotations + `}},"spec":{"replicas":2,"template":{"metadata":{},"spec":{"initContainers":[{"name":"i","image":"busybox:1"}],"containers":[{"name":"c","image":"` + image + `"}]}}}}`
}

func TestWebhook(t *testing.T) {
	p := DefaultPolicy()
	p.Enforce = true
	w := &Webhook{
		Index:    NewIndex([]*reeval.Record{record("sha256:bad", exploited("CVE-2024-3094")), record("sha256:ok")}),
		Policy:   p,
		Resolver: fakeResolver{"reg/app:bad": "sha256:bad-index", "reg/app:ok": "sha256:ok", "busybox:1": "sha256:ok"},
		Exempt:   map[string]bool{"kube-system": true},
		Now:      func() time.Time { return t0 },
	}
	// A tag that resolves to a multi-arch index finds the scan of its image.
	r := call(t, w, "Deployment", "CREATE", "shop", deployment("reg/app:bad", ""), "")
	if r.Allowed || r.Status == nil || r.Status.Code != 403 || !strings.Contains(r.Status.Message, "CVE-2024-3094") || strings.Contains(r.Status.Message, BreakGlass) {
		t.Fatalf("vulnerable: %+v", r)
	}
	if r := call(t, w, "Deployment", "CREATE", "shop", deployment("reg/app:ok", ""), ""); !r.Allowed {
		t.Fatalf("clean refused: %+v", r.Status)
	}
	// Unknown is not clean.
	if r := call(t, w, "Deployment", "CREATE", "shop", deployment("reg/unknown:1", ""), ""); r.Allowed || !strings.Contains(r.Status.Message, "could not be resolved") {
		t.Fatalf("unresolvable: %+v", r)
	}
	// Scaling an existing deployment introduces no image: not re-judged.
	if r := call(t, w, "Deployment", "UPDATE", "shop", deployment("reg/app:bad", ""), deployment("reg/app:bad", "")); !r.Allowed {
		t.Fatalf("scale refused: %+v", r.Status)
	}
	// Enforcement never trusts a controller reference alone.
	owned := `{"metadata":{"ownerReferences":[{"controller":true}]},"spec":{"containers":[{"image":"reg/app:bad"}]}}`
	bare := `{"metadata":{},"spec":{"containers":[{"image":"reg/app:bad"}]}}`
	if r := call(t, w, "Pod", "CREATE", "shop", owned, ""); r.Allowed {
		t.Fatal("owned pod bypassed enforcement")
	}
	if r := call(t, w, "Pod", "CREATE", "shop", bare, ""); r.Allowed {
		t.Fatal("bare pod admitted")
	}
	// CronJobs keep their pod template deeper.
	cron := `{"metadata":{},"spec":{"jobTemplate":{"spec":{"template":{"metadata":{},"spec":{"containers":[{"image":"reg/app:bad"}]}}}}}}`
	if r := call(t, w, "CronJob", "CREATE", "shop", cron, ""); r.Allowed {
		t.Fatal("cronjob admitted")
	}
	for _, group := range []string{"", "other", "responder"} {
		w.BreakGlassGroup = group
		r = call(t, w, "Deployment", "CREATE", "shop", deployment("reg/app:bad", `"krino.dev/break-glass":"INC-4211"`), "")
		if r.Allowed || r.AuditAnnotations["break-glass"] != "" {
			t.Fatal("unauthorized override")
		}
	}
	w.BreakGlassGroup = "responders"
	for _, reason := range []string{"   ", `x\ny`, strings.Repeat("a", 257)} {
		r = call(t, w, "Deployment", "CREATE", "shop", deployment("reg/app:bad", `"krino.dev/break-glass":"`+reason+`"`), "")
		if r.Allowed {
			t.Fatal("invalid reason")
		}
	}
	// Break-glass admits, says so, and leaves a record in the audit log.
	r = call(t, w, "Deployment", "CREATE", "shop", deployment("reg/app:bad", `"krino.dev/break-glass":"INC-4211 outage fix"`), "")
	if !r.Allowed || r.AuditAnnotations["break-glass"] != "INC-4211 outage fix" || !strings.Contains(r.AuditAnnotations["would-refuse"], "CVE-2024-3094") || len(r.Warnings) == 0 {
		t.Fatalf("break-glass: %+v", r)
	}
	if r := call(t, w, "Pod", "CREATE", "kube-system", bare, ""); !r.Allowed {
		t.Fatal("exempt namespace refused")
	}
	// Audit mode: admitted, with the reason shown to whoever deployed it.
	w.Policy.Enforce = false
	r = call(t, w, "Deployment", "CREATE", "shop", deployment("reg/app:bad", ""), "")
	if !r.Allowed || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "CVE-2024-3094") {
		t.Fatalf("audit: %+v", r)
	}
}

type failedResponse struct{ *httptest.ResponseRecorder }

func (failedResponse) Write([]byte) (int, error) { return 0, errors.New("connection closed") }

func TestWebhookAbortsFailedResponse(t *testing.T) {
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("incomplete response did not abort")
		}
	}()
	w := &Webhook{Exempt: map[string]bool{"system": true}}
	req := httptest.NewRequest(http.MethodPost, "/validate", strings.NewReader(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"test","namespace":"system"}}`))
	w.ServeHTTP(failedResponse{httptest.NewRecorder()}, req)
}
