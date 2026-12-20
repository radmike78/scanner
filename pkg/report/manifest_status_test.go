package report

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

const podStatusSample = `apiVersion: v1
kind: Pod
metadata: {name: application}
spec:
  containers:
  - name: api
    image: example.invalid/private@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    resources: {limits: {cpu: 1, memory: 1Gi}}
    securityContext: {runAsUser: 100}
  initContainers:
  - name: start
    image: example.invalid/staging:1
  ephemeralContainers:
  - name: check
    image: example.invalid/debug:1
status:
  containerStatuses:
  - name: api
    state: {running: {}}
    user: {linux: {uid: 0}}
    resources: {limits: {cpu: 1000m, memory: 1024Mi}}
    imageID: example.invalid/private@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  initContainerStatuses:
  - name: start
    state: {terminated: {reason: private}}
    user: {linux: {uid: 0}}
  ephemeralContainerStatuses:
  - name: check
    state: {running: {}}
    user: {linux: {uid: 2104}}
`

func TestReportedPodComparison(t *testing.T) {
	r, e := ReviewWorkload([]byte(podStatusSample))
	if e != nil || r.PodStatus == nil || len(r.PodStatus.Rows) != 3 || len(r.PodStatus.Findings) != 2 {
		t.Fatal(e, r)
	}
	rows := r.PodStatus.Rows
	if rows[0].User != "root" || rows[0].Image != "different" || rows[0].Resources != "match" || rows[1].Running || rows[1].User != "unknown" || rows[2].Kind != "debug" || rows[2].User != "non-root" {
		t.Fatal(rows)
	}
	data, e := json.Marshal(r)
	if e != nil || strings.Contains(string(data), "private") || strings.Contains(string(data), "2104") {
		t.Fatal("leaked supplied values")
	}
	changed := strings.ReplaceAll(strings.ReplaceAll(strings.Replace(podStatusSample, "uid: 0", "uid: 999", 1), "1024Mi", "256Mi"), strings.Repeat("b", 64), strings.Repeat("a", 64))
	result, e := ReviewWorkload([]byte(changed))
	if e != nil || result.PodStatus.Rows[0].Resources != "different" || result.PodStatus.Rows[0].Image != "digest match" || result.PodStatus.Rows[0].User != "different" {
		t.Fatal(e, result)
	}
	for _, bad := range []string{"{running: {}, waiting: {}}", "{running: {}, terminated: {}}"} {
		if _, e := ReviewWorkload([]byte(strings.Replace(podStatusSample, "{running: {}}", bad, 1))); e == nil {
			t.Fatal("ambiguous state")
		}
	}
	for _, bad := range []string{"api", "unknown"} {
		if _, e := ReviewWorkload([]byte(strings.Replace(podStatusSample, "- name: check\n    state:", "- name: "+bad+"\n    state:", 1))); e == nil {
			t.Fatal("mixed scope")
		}
	}
}

func TestManifestControlScopes(t *testing.T) {
	src := strings.Replace(sharedModel, "audience: private-audience", "expirationSeconds: 7200", 1)
	src = strings.Replace(src, "securityContext: {procMount: Unmasked}", "securityContext: {privileged: true, allowPrivilegeEscalation: false, seccompProfile: {type: Localhost}}", 1)
	ids := reviewIDs(t, src)
	for _, id := range []string{"serve/token-scope", "serve/privilege-conflict", "serve/local-profile"} {
		if !ids[id] {
			t.Fatal(id, ids)
		}
	}
	if ids["sidecar/token-scope"] || reviewIDs(t, sharedModel)["serve/token-scope"] {
		t.Fatal("token scope")
	}
	review, e := ReviewWorkload([]byte(podStatusSample))
	if e != nil || len(review.Coverage) != 7 {
		t.Fatal(e)
	}
	for _, c := range review.Coverage {
		if c.Assessed+c.Missing != c.Applicable || c.Reference == "" || c.Manual == "" {
			t.Fatal(c)
		}
		if c.Control == "CPU and memory limits" && (c.Applicable != 2 || c.Assessed != 1 || c.Missing != 1) {
			t.Fatal(c)
		}
	}
}
