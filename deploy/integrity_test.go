package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"
)

func TestWorkerSource(t *testing.T) {
	objects := load(t, "integrity/base/controls.yaml")
	objects = append(objects, load(t, "integrity/base/job.yaml")...)
	checkWorker(t, objects, "base")
}

func TestRenderedWorker(t *testing.T) {
	dir := os.Getenv("KRINO_RENDER_DIR")
	if dir == "" {
		t.Skip("rendered during dependency and manifest validation")
	}
	for _, platform := range []string{"kubernetes", "openshift"} {
		t.Run(platform, func(t *testing.T) { checkWorker(t, load(t, filepath.Join(dir, platform+".yaml")), platform) })
	}
}

func checkWorker(t *testing.T, objects []object, platform string) {
	t.Helper()
	all := map[string]object{}
	for _, o := range objects {
		kind := o["kind"].(string)
		all[kind] = o
		if platform != "base" && o["metadata"].(object)["namespace"] != "krino-integrity" {
			t.Fatal("unexpected namespace")
		}
	}
	if len(objects) != 3 || len(all) != 3 || all["Job"] == nil || all["NetworkPolicy"] == nil || all["ServiceAccount"] == nil {
		t.Fatal("expected only worker, identity and network policy")
	}
	sa := all["ServiceAccount"]
	if sa["automountServiceAccountToken"] != false || sa["metadata"].(object)["name"] != "krino-integrity" {
		t.Fatal("unsafe account")
	}
	job := all["Job"]["spec"].(object)
	if job["backoffLimit"] != float64(0) || job["activeDeadlineSeconds"] != float64(120) || job["ttlSecondsAfterFinished"] != float64(300) {
		t.Fatal("unbounded job lifetime")
	}
	template := job["template"].(object)
	metadata := template["metadata"].(object)
	annotations, _ := metadata["annotations"].(object)
	if platform == "openshift" && annotations["openshift.io/required-scc"] != "restricted-v2" {
		t.Fatal("SCC pin missing")
	}
	pod := template["spec"].(object)
	if err := checkPod(pod); err != nil {
		t.Fatal(err)
	}
	if pod["restartPolicy"] != "Never" || pod["serviceAccountName"] != "krino-integrity" || pod["automountServiceAccountToken"] != false || pod["enableServiceLinks"] != false {
		t.Fatal("unexpected pod identity or service settings")
	}
	for _, key := range []string{"initContainers", "ephemeralContainers", "imagePullSecrets"} {
		if pod[key] != nil {
			t.Fatal(key)
		}
	}
	if len(asSlice(pod["volumes"])) != 1 || len(asSlice(pod["containers"])) != 1 {
		t.Fatal("unexpected additional volume or container")
	}
	c := asSlice(pod["containers"])[0].(object)
	// A valid request/limit ratio alone can leave the Job incompatible
	// with the worker's fail-closed cgroup ceilings.
	limits := c["resources"].(object)["limits"].(object)
	if !workerLimits(limits) {
		t.Fatal("worker exceeds its runtime envelope")
	}

	for _, key := range []string{"env", "envFrom", "command", "ports", "volumeDevices"} {
		if c[key] != nil {
			t.Fatal(key)
		}
	}
	for _, obj := range []object{pod, c} {
		sc := obj["securityContext"].(object)
		for _, field := range []string{"runAsUser", "runAsGroup", "fsGroup"} {
			if sc[field] != nil {
				t.Fatal("fixed ID", field)
			}
		}
	}
	volume := asSlice(pod["volumes"])[0].(object)
	claim := volume["persistentVolumeClaim"].(object)
	mounts := asSlice(c["volumeMounts"])
	if len(mounts) != 1 || claim["readOnly"] != true || claim["claimName"] != "krino-immutable-input" {
		t.Fatal("expected read-only claim")
	}
	m := mounts[0].(object)
	if m["mountPath"] != "/input" || m["readOnly"] != true || m["name"] != volume["name"] {
		t.Fatal("untrusted mount")
	}
	if platform != "base" {
		args := strs(c["args"])
		if c["image"] != "ghcr.io/radmike78/krino-integrity@sha256:"+strings.Repeat("a", 64) || len(args) != 1 || args[0] != "sha256:"+strings.Repeat("b", 64) {
			t.Fatal("wrong pins")
		}
	}
	network := all["NetworkPolicy"]["spec"].(object)
	labels := network["podSelector"].(object)["matchLabels"].(object)
	const key = "app.kubernetes.io/name"
	if len(labels) != 1 || labels[key] != "krino-integrity" || metadata["labels"].(object)[key] != labels[key] {
		t.Fatal("worker policy selector mismatch")
	}
	types := strs(network["policyTypes"])
	if !has(types, "Ingress") || !has(types, "Egress") || len(asSlice(network["ingress"])) != 0 || len(asSlice(network["egress"])) != 0 {
		t.Fatal("worker needs default-deny in both directions")
	}
}

func workerLimits(limits object) bool {
	for key, cap := range map[string]string{"cpu": "500m", "memory": "128Mi", "ephemeral-storage": "16Mi"} {
		raw, ok := limits[key].(string)
		if !ok {
			return false
		}
		q, err := resource.ParseQuantity(raw)
		if err != nil || q.Sign() <= 0 || q.Cmp(resource.MustParse(cap)) > 0 {
			return false
		}
	}
	return true
}

func TestWorkerBudgetAdmission(t *testing.T) {
	limits := object{"cpu": "500m", "memory": "128Mi", "ephemeral-storage": "16Mi"}
	for field, above := range map[string]string{"cpu": "501m", "memory": "129Mi", "ephemeral-storage": "17Mi"} {
		before := limits[field]
		for _, bad := range []any{above, nil, "0", "invalid"} {
			limits[field] = bad
			if workerLimits(limits) {
				t.Fatal("accepted", field, bad)
			}
		}
		limits[field] = before
	}
}
