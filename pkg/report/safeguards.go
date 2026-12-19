package report

// Safeguard is a derived observation, independent of CVE presence. It is
// deliberately outside the signed reviewer document and scored practice packs.
type Safeguard struct {
	Title  string   `json:"title"`
	Risk   string   `json:"risk"`
	Action string   `json:"action"`
	Impact string   `json:"impact"`
	Verify string   `json:"verify"`
	Source Guidance `json:"source"`
}

func safeguards(d WorkloadReview) []Safeguard {
	var out []Safeguard
	if d.Seccomp == "unconfined" {
		out = append(out, Safeguard{"Unfiltered system calls", "The process can request kernel operations a filter might otherwise deny.", "Test RuntimeDefault or a reviewed Localhost profile on this Linux container.", "Some runtimes or device libraries need specific system calls.", "Check the admitted container and runtime filter, then repeat startup and workload transactions.", guidance["pss"]})
	}
	for _, c := range d.AddedCapabilities {
		if c != "NET_BIND_SERVICE" {
			out = append(out, Safeguard{"Additional kernel permissions", "The observed additions exceed the Restricted Linux capability set. A compromised process could use those extra permissions.", "Drop ALL and add back only NET_BIND_SERVICE if needed for a low port.", "Network helpers and other supporting processes may need redesign.", "Inspect the admitted pod including init and ephemeral containers. Check effective permissions and service readiness.", guidance["pss"]})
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
		out = append(out, Safeguard{"Network policy coverage", "No selecting " + direction + " policy was reported. Other network controls may still restrict connections.", "List required service flows before introducing a default deny policy and specific exceptions.", "DNS, health probes and dependency connections may be interrupted.", "Confirm enforcement by the network plugin. Test a required flow and a prohibited flow with disposable workloads.", guidance["kube"]})
	}
	if d.SecretMount && d.Storage == "read-write" {
		out = append(out, Safeguard{"Credentials and writable storage", "This container has both a mounted secret and writable storage. Sensitive values copied into logs or files could outlive a credential rotation.", "Mount only required keys in the consuming container and limit write permissions to necessary paths.", "Changing paths or permissions may interrupt credential reload and persistence.", "Exercise rotation with test credentials and confirm that logs and retained data contain no test secret.", guidance["kube"]})
	}
	return out
}
