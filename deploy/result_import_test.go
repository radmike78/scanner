package deploy

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestResultImportJob(t *testing.T) {
	dir := os.Getenv("KRINO_RENDER_DIR")
	if dir == "" {
		t.Skip("rendered during deployment validation")
	}
	for _, platform := range []string{"kubernetes", "openshift"} {
		t.Run(platform, func(t *testing.T) {
			objects := load(t, filepath.Join(dir, "results-"+platform+".yaml"))
			all := map[string]object{}
			for _, o := range objects {
				if o["metadata"].(object)["namespace"] != "krino-results" {
					t.Fatal("namespace mismatch")
				}
				all[o["kind"].(string)] = o
			}
			sa := all["ServiceAccount"]
			if len(objects) != 3 || sa["automountServiceAccountToken"] != false || sa["metadata"].(object)["name"] != "krino-results" {
				t.Fatal("unexpected grants")
			}
			job := all["Job"]["spec"].(object)
			if job["backoffLimit"] != float64(0) || job["activeDeadlineSeconds"] != float64(120) || job["ttlSecondsAfterFinished"] != float64(300) {
				t.Fatal("unbounded Job")
			}
			template := job["template"].(object)
			meta := template["metadata"].(object)
			if platform == "openshift" && meta["annotations"].(object)["openshift.io/required-scc"] != "restricted-v2" {
				t.Fatal("wrong SCC")
			}
			policy := all["NetworkPolicy"]["spec"].(object)
			const key = "app.kubernetes.io/name"
			labels := policy["podSelector"].(object)["matchLabels"].(object)
			if len(labels) != 1 || labels[key] != "krino-results" || labels[key] != meta["labels"].(object)[key] || !has(strs(policy["policyTypes"]), "Ingress", "Egress") || len(asSlice(policy["ingress"]))+len(asSlice(policy["egress"])) != 0 {
				t.Fatal("network isolation")
			}
			pod := template["spec"].(object)
			if err := checkPod(pod); err != nil {
				t.Fatal(err)
			}
			if pod["automountServiceAccountToken"] != false || pod["serviceAccountName"] != "krino-results" || pod["enableServiceLinks"] != false || pod["restartPolicy"] != "Never" || pod["initContainers"] != nil || pod["ephemeralContainers"] != nil || len(asSlice(pod["containers"])) != 1 {
				t.Fatal("pod isolation")
			}
			c := asSlice(pod["containers"])[0].(object)
			expected := []string{"import-results", "--input", "/input/results.json", "--output", "/output/snapshot.json", "--require-complete"}
			if c["image"] != "ghcr.io/radmike78/krino@sha256:"+strings.Repeat("d", 64) || !slices.Equal(strs(c["args"]), expected) || c["env"] != nil || c["envFrom"] != nil || c["ports"] != nil || c["command"] != nil {
				t.Fatal("untrusted worker")
			}
			for _, scope := range []object{pod, c} {
				sc := scope["securityContext"].(object)
				if sc["runAsUser"] != nil || sc["runAsGroup"] != nil || sc["fsGroup"] != nil {
					t.Fatal("fixed UID or GID")
				}
			}
			volumes, mounts := asSlice(pod["volumes"]), asSlice(c["volumeMounts"])
			if len(volumes) != 2 || len(mounts) != 2 {
				t.Fatal("unexpected data paths")
			}
			for i, role := range []string{"input", "output"} {
				volume, mount := volumes[i].(object), mounts[i].(object)
				claim := volume["persistentVolumeClaim"].(object)
				if claim["claimName"] != "krino-result-"+role || mount["name"] != volume["name"] || mount["mountPath"] != "/"+role || (mount["readOnly"] == true) != (i == 0) || (claim["readOnly"] == true) != (i == 0) {
					t.Fatal("volume permissions", role)
				}
			}
		})
	}
}

func TestResultImportChart(t *testing.T) {
	dir := os.Getenv("KRINO_RENDER_DIR")
	if dir == "" {
		t.Skip("requires rendered Helm comparison")
	}
	if _, err := os.Stat(filepath.Join(dir, "reference-kubernetes.yaml")); os.IsNotExist(err) {
		t.Skip("Kustomize-only validation")
	}
	for _, platform := range []string{"kubernetes", "openshift"} {
		read := func(prefix string) map[string]object {
			result := map[string]object{}
			for _, obj := range load(t, filepath.Join(dir, prefix+"-"+platform+".yaml")) {
				kind := obj["kind"].(string)
				if result[kind] != nil {
					t.Fatal("duplicate object", kind)
				}
				result[kind] = obj
			}
			return result
		}
		want := read("reference")
		if len(want) != 3 || !reflect.DeepEqual(read("results"), want) {
			t.Fatal(platform, "Helm and Kustomize differ")
		}
		delete(want, "Job")
		if !reflect.DeepEqual(read("controls"), want) {
			t.Fatal(platform, "unexpected resources before job activation")
		}
	}
}
