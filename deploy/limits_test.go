package deploy

import (
	"fmt"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"
)

// Validate both shipped workload templates. This is a source policy check.
// Cluster admission, image defaults and storage ownership need live tests.
func TestWorkloadLimits(t *testing.T) {
	for _, path := range []string{"operator/deployment.yaml", "admission/deployment.yaml"} {
		t.Run(path, func(t *testing.T) {
			count := 0
			for _, obj := range load(t, path) {
				if obj["kind"] != "Deployment" {
					continue
				}
				count++
				pod := obj["spec"].(object)["template"].(object)["spec"].(object)
				if err := checkPod(pod); err != nil {
					t.Error(err)
				}
			}
			if count != 1 {
				t.Fatalf("expected one workload, got %d", count)
			}
		})
	}
}

func checkPod(pod object) error {
	context, _ := pod["securityContext"].(object)
	profile, _ := context["seccompProfile"].(object)
	if context["runAsNonRoot"] != true || profile["type"] != "RuntimeDefault" || len(asSlice(pod["containers"])) == 0 {
		return fmt.Errorf("expected non-root workload with runtime default seccomp")
	}
	for _, field := range []string{"hostPID", "hostIPC", "hostNetwork"} {
		if pod[field] == true {
			return fmt.Errorf("host namespace %s", field)
		}
	}
	for _, volume := range asSlice(pod["volumes"]) {
		v := volume.(object)
		if _, ok := v["hostPath"]; ok {
			return fmt.Errorf("host volume")
		}
		if dir, ok := v["emptyDir"].(object); ok {
			q, err := resource.ParseQuantity(fmt.Sprint(dir["sizeLimit"]))
			if err != nil || q.Sign() <= 0 {
				return fmt.Errorf("unbounded scratch volume %v", v["name"])
			}
		}
	}
	for _, group := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for _, raw := range asSlice(pod[group]) {
			c := raw.(object)
			sc, _ := c["securityContext"].(object)
			caps, _ := sc["capabilities"].(object)
			override, _ := sc["seccompProfile"].(object)
			if sc["privileged"] == true || sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true ||
				sc["runAsNonRoot"] == false || fmt.Sprint(sc["runAsUser"]) == "0" || (override != nil && override["type"] != "RuntimeDefault") ||
				!has(strs(caps["drop"]), "ALL") || len(asSlice(caps["add"])) > 0 {
				return fmt.Errorf("unsafe security context on %v", c["name"])
			}
			res, _ := c["resources"].(object)
			requests, _ := res["requests"].(object)
			limits, _ := res["limits"].(object)
			for _, key := range []string{"cpu", "memory", "ephemeral-storage"} {
				minimum, err := resource.ParseQuantity(fmt.Sprint(requests[key]))
				maximum, err2 := resource.ParseQuantity(fmt.Sprint(limits[key]))
				if err != nil || err2 != nil || minimum.Sign() <= 0 || maximum.Cmp(minimum) < 0 {
					return fmt.Errorf("invalid %s request or limit on %v", key, c["name"])
				}
			}
		}
	}
	return nil
}
