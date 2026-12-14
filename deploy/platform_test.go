package deploy

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPlatformDeployment(t *testing.T) {
	dir := os.Getenv("KRINO_PLATFORM_RENDER")
	if dir == "" {
		t.Skip("run scripts/test_platform_chart.sh")
	}
	for _, target := range []string{"kubernetes", "openshift"} {
		read := func(prefix string) map[string]object {
			all := map[string]object{}
			for _, item := range load(t, filepath.Join(dir, prefix+"-"+target+".yaml")) {
				meta := item["metadata"].(object)
				key := item["kind"].(string) + "/" + meta["name"].(string)
				if meta["namespace"] != "krino-platform" || all[key] != nil {
					t.Fatal("unexpected namespace or duplicate", key)
				}
				all[key] = item
			}
			return all
		}
		objects := read("platform")
		if len(objects) != 5 {
			t.Fatal("unexpected resources")
		}
		if os.Getenv("KRINO_COMPARE_HELM") == "1" && !reflect.DeepEqual(objects, read("helm")) {
			t.Fatal("chart drift", target)
		}
		current := read("current")
		if os.Getenv("KRINO_COMPARE_HELM") == "1" && !reflect.DeepEqual(current, read("helm-current")) {
			t.Fatal("current chart drift", target)
		}
		// Permit only the four intended changes to the reviewed installation.
		podSpec := func(resources map[string]object) object {
			return resources["Deployment/krino-console"]["spec"].(object)["template"].(object)["spec"].(object)
		}
		fixed, live := podSpec(objects), podSpec(current)
		container := func(p object, group string) object { return asSlice(p[group])[0].(object) }
		secret := func(p object) object { return container(p, "volumes")["secret"].(object) }
		probe := func(p object) object { return container(p, "containers")["readinessProbe"].(object)["exec"].(object) }
		if secret(live)["secretName"] != "krino-current" || !slices.Equal(strs(container(live, "initContainers")["args"]), []string{"stage", "current"}) {
			t.Fatal("stream trust projection", target)
		}
		params := []string{"--config", "/run/krino/db.json", "--stream=payments", "--policy", "/run/krino/policy.json", "--key", "/run/krino/producer.pem"}
		want := append([]string{"current-console"}, params...)
		want = append(want, "--console-config", "/run/krino/console.json")
		if !slices.Equal(strs(container(live, "containers")["args"]), want) || !slices.Equal(strs(probe(live)["command"]), append([]string{"/krino-platform", "stream-ready"}, params...)) {
			t.Fatal("stream binding", target)
		}
		secret(live)["secretName"] = secret(fixed)["secretName"]
		probe(live)["command"] = probe(fixed)["command"]
		for _, group := range []string{"containers", "initContainers"} {
			container(live, group)["args"] = container(fixed, group)["args"]
		}
		if !reflect.DeepEqual(objects, current) {
			t.Fatal("unexpected stream security or deployment difference", target)
		}
		policy := objects["NetworkPolicy/krino-platform"]["spec"].(object)
		if !reflect.DeepEqual(policy, loadPolicy(t)) {
			t.Fatal("network access", target)
		}
		for _, role := range []string{"worker", "console"} {
			name := "krino-" + role
			if objects["ServiceAccount/"+name]["automountServiceAccountToken"] != false {
				t.Fatal("service account")
			}
			deployment := objects["Deployment/"+name]["spec"].(object)
			if deployment["replicas"] != float64(1) || deployment["strategy"].(object)["type"] != "Recreate" {
				t.Fatal("shared login")
			}
			template := deployment["template"].(object)
			if target == "openshift" && template["metadata"].(object)["annotations"].(object)["openshift.io/required-scc"] != "restricted-v2" {
				t.Fatal("SCC")
			}
			pod := template["spec"].(object)
			if err := checkPod(pod); err != nil {
				t.Fatal(err)
			}
			if pod["serviceAccountName"] != name || pod["automountServiceAccountToken"] != false || pod["enableServiceLinks"] != false || pod["securityContext"].(object)["runAsUser"] != nil || pod["ephemeralContainers"] != nil {
				t.Fatal("privileges")
			}
			volumes := asSlice(pod["volumes"])
			if len(volumes) != 2 || volumes[0].(object)["secret"].(object)["secretName"] != name || volumes[1].(object)["emptyDir"].(object)["medium"] != "Memory" {
				t.Fatal("secret scope")
			}
			for _, group := range []string{"containers", "initContainers"} {
				containers := asSlice(pod[group])
				if len(containers) != 1 {
					t.Fatal("unexpected container count")
				}
				c := containers[0].(object)
				if c["image"] != "ghcr.io/radmike78/krino-platform@sha256:"+strings.Repeat("d", 64) || c["env"] != nil || c["envFrom"] != nil || c["ports"] != nil || c["command"] != nil || c["securityContext"].(object)["runAsUser"] != nil {
					t.Fatal("unsafe container")
				}
				mounts := asSlice(c["volumeMounts"])
				args := strs(c["args"])
				if group == "initContainers" {
					if !slices.Equal(args, []string{"stage", role}) || len(mounts) != 2 || mounts[0].(object)["readOnly"] != true {
						t.Fatal("unexpected staging")
					}
					continue
				}
				if len(mounts) != 1 || mounts[0].(object)["readOnly"] != true || mounts[0].(object)["name"] != "credentials" || args[0] != role {
					t.Fatal("runtime credentials")
				}
				if role == "console" && args[4] != "11111111-2222-4333-8444-555555555555" {
					t.Fatal("assessment binding")
				}
				probe := strs(c["readinessProbe"].(object)["exec"].(object)["command"])
				if !slices.Equal(probe, []string{"/krino-platform", "ready", "--config", "/run/krino/db.json", "--role", role}) {
					t.Fatal("readiness")
				}
			}
		}
	}
}

func loadPolicy(t *testing.T) object {
	t.Helper()
	return object{"podSelector": object{}, "policyTypes": []any{"Ingress", "Egress"}, "ingress": []any{}, "egress": []any{object{
		"ports": []any{object{"port": float64(5432), "protocol": "TCP"}},
		"to":    []any{object{"ipBlock": object{"cidr": "10.20.30.40/32"}}},
	}}}
}
