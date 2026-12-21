package report

// Counts describe field availability, never favorable control outcomes.
// A configured but unsafe field is assessed and can produce a warning.
type ManifestCoverage struct {
	Control    string `json:"control"`
	Applicable int    `json:"applicable"`
	Assessed   int    `json:"assessed"`
	Missing    int    `json:"missing"`
	Manual     string `json:"manual"`
	Reference  string `json:"reference"`
}

func manifestCoverage(groups [][]manifestContainer, pod manifestSecurity) []ManifestCoverage {
	const pss = "Kubernetes Pod Security Standards v1.34"
	rules := []ManifestCoverage{
		{Control: "Non-root requirement", Manual: "Check the process identity and any user namespace mapping.", Reference: pss + " · NIST SP 800-53 Rev. 5 AC-6"},
		{Control: "Privilege escalation", Manual: "Check NoNewPrivs on the actual process.", Reference: pss + " · NIST SP 800-53 Rev. 5 AC-6"},
		{Control: "Read-only root", Manual: "Review other writable paths and persistent volumes.", Reference: "NSA/CISA Kubernetes Hardening Guidance v1.2"},
		{Control: "System call filter", Manual: "Verify the selected profile is loaded.", Reference: pss},
		{Control: "AppArmor", Manual: "Determine whether each node supports and enforces the profile.", Reference: pss},
		{Control: "CPU and memory limits", Manual: "Check namespace defaults, quota and actual cgroup limits.", Reference: "NIST SP 800-53 Rev. 5 SC-6"},
		{Control: "Immutable image", Manual: "Validate the publisher, signature and approved base lineage.", Reference: "SLSA v1.0 · NIST SP 800-53 Rev. 5 SI-7"},
	}
	for k, group := range groups {
		for _, c := range group {
			s := c.Security
			cpuField, memoryField := scalarQuantity(c.Resources.Limits["cpu"]), scalarQuantity(c.Resources.Limits["memory"])
			_, cpu := positiveRequest(cpuField)
			_, memory := positiveRequest(memoryField)
			for i, known := range []bool{s.NonRoot != nil || pod.NonRoot != nil, s.Escalation != nil, s.ReadOnly != nil, s.Seccomp.Type != "" || pod.Seccomp.Type != "", s.AppArmor.Type != "" || pod.AppArmor.Type != "", cpu && memory && cpuField != "" && memoryField != "", c.Image != ""} {
				if i == 5 && k == 2 {
					continue
				}
				rules[i].Applicable++
				if known {
					rules[i].Assessed++
				} else {
					rules[i].Missing++
				}
			}
		}
	}
	return rules
}
