package report

import (
	stdjson "encoding/json"
	"encoding/json/v2"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
)

type PodComparison struct {
	Rows     []ContainerComparison `json:"rows"`
	Findings []ManifestFinding     `json:"findings"`
	Manual   []string              `json:"manual"`
}
type ContainerComparison struct {
	Groups    string `json:"groups"`
	Mounts    string `json:"mounts"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Running   bool   `json:"running"`
	User      string `json:"user"`
	Image     string `json:"image"`
	Resources string `json:"resources"`
}
type podStatusEntry struct {
	Mounts []statusMount `json:"volumeMounts"`
	Name   string        `json:"name"`
	State  struct {
		Running    *struct{} `json:"running"`
		Waiting    *struct{} `json:"waiting"`
		Terminated *struct{} `json:"terminated"`
	} `json:"state"`
	ImageID string `json:"imageID"`
	User    struct {
		Linux struct {
			UID    *int64  `json:"uid"`
			GID    *int64  `json:"gid"`
			Groups []int64 `json:"supplementalGroups"`
		} `json:"linux"`
	} `json:"user"`
	Resources struct {
		Limits map[string]any `json:"limits"`
	} `json:"resources"`
}

func budgetComparison(want, reported map[string]any) string {
	missing := false
	for _, res := range []string{"cpu", "memory"} {
		left, right := scalarQuantity(want[res]), scalarQuantity(reported[res])
		if len(left) > 64 || len(right) > 64 {
			missing = true
			continue
		}
		a, e1 := resource.ParseQuantity(left)
		b, e2 := resource.ParseQuantity(right)
		if e1 != nil || e2 != nil || a.Sign() <= 0 || b.Sign() <= 0 {
			missing = true
			continue
		}
		if a.Cmp(b) != 0 {
			return "different"
		}
	}
	if missing {
		return "unknown"
	}
	return "match"
}

// status is a separate, untrusted projection. It cannot grant scan authority,
// establish the active process identity, or be carried into a proposal.
func comparePodStatus(raw any, p manifestPod) (*PodComparison, error) {
	encoded, err := stdjson.Marshal(raw)
	var status struct {
		Containers []podStatusEntry `json:"containerStatuses"`
		Init       []podStatusEntry `json:"initContainerStatuses"`
		Debug      []podStatusEntry `json:"ephemeralContainerStatuses"`
	}
	if err != nil || json.Unmarshal(encoded, &status) != nil {
		return nil, invalidManifest
	}
	result := &PodComparison{Manual: []string{
		"Confirm effective capabilities, privilege escalation, mount protection and seccomp, AppArmor and SELinux enforcement on the target node.",
		"Review namespace quotas, admission exceptions, service account permissions and token audience separately.",
		"Authenticate the publisher, resolve the platform manifest and verify the running image from a trusted inventory.",
	}}
	findings := ManifestReview{Findings: []ManifestFinding{}}
	for _, g := range []struct {
		name     string
		spec     []manifestContainer
		observed []podStatusEntry
	}{
		{"application", p.Containers, status.Containers}, {"init", p.Init, status.Init}, {"debug", p.Ephemeral, status.Debug},
	} {
		if len(g.observed) > len(g.spec) {
			return nil, invalidManifest
		}
		lookup := map[string]podStatusEntry{}
		for _, s := range g.observed {
			state := s.State
			if s.Name == "" || lookup[s.Name].Name != "" || state.Running != nil && (state.Terminated != nil || state.Waiting != nil) || state.Waiting != nil && state.Terminated != nil {
				return nil, invalidManifest
			}
			lookup[s.Name] = s
		}
		for _, c := range g.spec {
			s := lookup[c.Name]
			delete(lookup, c.Name)
			row := ContainerComparison{Name: c.Name, Kind: g.name, Running: s.State.Running != nil, User: "unknown", Groups: "unknown", Mounts: "unknown", Image: "unknown", Resources: "unknown"}
			if row.Running {
				add := findings.at(c.Name)
				row.Groups, err = s.compareGroups(c.Security, p.Security, add)
				if err != nil {
					return nil, err
				}
				row.Mounts, err = s.compareMounts(c.Mounts, add)
				if err != nil {
					return nil, err
				}
				uid := s.User.Linux.UID
				expected := c.Security.User
				if expected == nil {
					expected = p.Security.User
				}
				if uid != nil {
					if *uid < 0 || *uid > 4294967294 {
						return nil, invalidManifest
					}
					switch {
					case *uid == 0:
						row.User = "root"
						add("status-root", "Container", "high", "Initial process reported as root", "The exported status reports UID zero. A privileged process could alter protected data. Current privileges may have changed.", "Verify the image user and admission settings. Require non-root execution and a dedicated UID.", "Confirm the effective identity in a fresh trusted observation after restart.", "Kubernetes v1.33 · ContainerStatus.user · NIST SP 800-53 Rev. 5 AC-6")
					case expected != nil && *uid != *expected:
						row.User = "different"
						add("status-user", "Container", "review", "Initial UID differs from the requested user", "Unexpected file access or application failures may result from a different identity.", "Compare image, admission and runtime user mappings before changing file ownership.", "Confirm the expected mapped UID can access only authorized data.", "Kubernetes v1.33 · ContainerStatus.user · NIST SP 800-53 Rev. 5 AC-6")
					default:
						row.User = "non-root"
					}
				}
				ref := strings.TrimPrefix(s.ImageID, "docker-pullable://")
				if immutableArtifact(c.Image) && immutableArtifact(ref) {
					_, want, _ := strings.Cut(c.Image, "@")
					_, got, _ := strings.Cut(ref, "@")
					row.Image = "digest match"
					if want != got {
						row.Image = "different"
						add("status-image", "Container", "review", "Image identifiers need reconciliation", "An index and its platform image can have different digests. A different build could also require a new vulnerability review.", "Resolve the pinned index for the node platform and verify its signer before associating assessment results.", "Compare the platform manifest digest with fresh runtime inventory.", "NIST SP 800-53 Rev. 5 CM-8 · SLSA v1.0")
					}
				}
				row.Resources = budgetComparison(c.Resources.Limits, s.Resources.Limits)
				if row.Resources == "different" {
					add("status-budget", "Container", "review", "Reported limits differ from the specification", "A resize may be pending. A smaller limit can interrupt service and a larger limit may increase pressure on other applications.", "Review resize conditions, quotas and measured peak load before adjusting limits.", "Recheck CPU and memory limits after the change has settled.", "Kubernetes v1.33 · ContainerStatus.resources · NIST SP 800-53 Rev. 5 SC-6")
				}
			}
			result.Rows = append(result.Rows, row)
		}
		if len(lookup) > 0 {
			return nil, invalidManifest
		}
	}
	result.Findings = findings.Findings
	return result, nil
}
