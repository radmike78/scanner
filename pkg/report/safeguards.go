package report

import "strings"

// Safeguard is a derived observation, independent of CVE presence. It is
// deliberately outside the signed reviewer document and scored practice packs.
type Safeguard struct {
	Rule     string   `json:"rule"`
	Observed string   `json:"observed"`
	Rollback string   `json:"rollback"`
	Title    string   `json:"title"`
	Risk     string   `json:"risk"`
	Action   string   `json:"action"`
	Impact   string   `json:"impact"`
	Verify   string   `json:"verify"`
	Source   Guidance `json:"source"`
}

func safeguards(d WorkloadReview) []Safeguard {
	var out []Safeguard
	if d.Seccomp == "unconfined" {
		out = append(out, Safeguard{"seccomp", "seccompProfile is Unconfined", "If required operations fail, restore the last approved profile and repeat the readiness check.", "Unfiltered system calls", "The process can request kernel operations a filter might otherwise deny.", "Test RuntimeDefault or a reviewed Localhost profile on this Linux container.", "Some runtimes or device libraries need specific system calls.", "Check the admitted container and runtime filter, then repeat startup and workload transactions.", guidance["pss"]})
	}
	for _, c := range d.AddedCapabilities {
		if c != "NET_BIND_SERVICE" {
			out = append(out, Safeguard{"capabilities", "Added capabilities include " + strings.Join(d.AddedCapabilities, ", "), "Restore the previous approved capability set on the isolated copy and verify the affected operation.", "Additional kernel permissions", "The observed additions exceed the Restricted Linux capability set. A compromised process could use those extra permissions.", "Drop ALL and add back only NET_BIND_SERVICE if needed for a low port.", "Network helpers and other supporting processes may need redesign.", "Inspect the admitted pod including init and ephemeral containers. Check effective permissions and service readiness.", guidance["pss"]})
			break
		}
	}
	if d.Ingress == "unselected" || d.Egress == "unselected" {
		direction := "inbound and outbound"
		if d.Ingress != "unselected" {
			direction = "outbound"
		} else if d.Egress != "unselected" {
			direction = "inbound"
		}
		out = append(out, Safeguard{"network-policy", "Unselected direction · " + direction, "Revert only the policy change and retest required and denied flows.", "Network policy coverage", "No selecting " + direction + " policy was reported. Other network controls may still restrict connections.", "List required service flows before introducing a default deny policy and specific exceptions.", "DNS, health probes and dependency connections may be interrupted.", "Confirm enforcement by the network plugin. Test a required flow and a prohibited flow with disposable workloads.", guidance["kube"]})
	}
	if d.SecretMount && d.Storage == "read-write" {
		out = append(out, Safeguard{"secret-storage", "Secret mount and read-write storage observed", "Restore the approved mount definitions. Keep rotated credentials and check application access.", "Credentials and writable storage", "This container has both a mounted secret and writable storage. Sensitive values copied into logs or files could outlive a credential rotation.", "Mount only required keys in the consuming container and limit write permissions to necessary paths.", "Changing paths or permissions may interrupt credential reload and persistence.", "Exercise rotation with test credentials and confirm that logs and retained data contain no test secret.", guidance["kube"]})
	}
	if d.Privileges == "privileged" {
		out = append(out, Safeguard{"privileged", "Reviewer reported a privileged container", "Restore the previously approved workload specification on the isolated copy and repeat startup tests.", "Privileged container", "Privileged execution can bypass normal container restrictions and increase the impact of an application failure.", "Test securityContext.privileged set to false and grant only reviewed device access.", "Drivers and infrastructure agents may lose required device access.", "Check the admitted pod and effective privileges on every container. Exercise dependent operations.", guidance["pss"]})
	}
	if d.SELinux == "disabled" || d.SELinux == "permissive" {
		out = append(out, Safeguard{"selinux", "SELinux mode · " + d.SELinux, "Restore the previous approved labels and policy on the test worker and repeat volume access checks.", "Mandatory access controls", "SELinux is not enforcing its access decisions. Other controls may still restrict the process.", "Test vendor-supported enforcing mode and workload labels in an isolated node pool.", "Incorrect labels can block persistent storage and service startup.", "Verify effective enforcement and test permitted and denied paths with disposable data.", guidance["kube"]})
	}
	return out
}
