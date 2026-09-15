package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
)

// Estate is what this scan actually found. Reports are shaped by it so the tool
// never talks about things the customer does not run: a shop with nothing but
// Docker containers should never see the word "VM", and a Linux-only estate
// should never be told about Windows servicing.
type Estate struct {
	Images            int      `json:"images"`
	RunningContainers int      `json:"running_containers"`
	VMDisks           int      `json:"vm_disks"`
	RunningVMs        int      `json:"running_vms"`
	Nodes             int      `json:"nodes"`
	Runtimes          []string `json:"runtimes,omitempty"`
	Linux             bool     `json:"linux"`
	Windows           bool     `json:"windows"`
	// Orchestrated is true when any asset carries Kubernetes placement. Plain
	// Docker and Podman hosts have none, and reports for them should not
	// mention namespaces, Services or clusters.
	Orchestrated bool `json:"orchestrated"`
}

// Survey builds the estate profile from a scan graph.
func Survey(g *asset.Graph) Estate {
	var e Estate
	if g == nil {
		return e
	}
	runtimes := map[string]bool{}
	for _, a := range g.Assets {
		switch a.Kind {
		case asset.KindContainerImage:
			e.Images++
		case asset.KindRunningContainer:
			e.RunningContainers++
		case asset.KindVMDisk:
			e.VMDisks++
		case asset.KindRunningVM:
			e.RunningVMs++
		case asset.KindNode:
			e.Nodes++
		}
		if a.Source.Runtime != "" {
			runtimes[string(a.Source.Runtime)] = true
		}
		switch a.Platform.OS {
		case "windows":
			e.Windows = true
		case "linux":
			e.Linux = true
		}
		if a.Workload != nil && (a.Workload.Namespace != "" || a.Workload.Cluster != "") {
			e.Orchestrated = true
		}
	}
	for r := range runtimes {
		e.Runtimes = append(e.Runtimes, r)
	}
	sort.Strings(e.Runtimes)
	return e
}

// HasVMs reports whether anything VM-shaped was found. Callers use it to decide
// whether VM wording belongs in the output at all.
func (e Estate) HasVMs() bool { return e.VMDisks > 0 || e.RunningVMs > 0 }

// Describe is a one-line inventory in the customer's own terms.
func (e Estate) Describe() string {
	var parts []string
	if e.Images > 0 {
		parts = append(parts, count(e.Images, "container image", "container images"))
	}
	if e.RunningContainers > 0 {
		parts = append(parts, count(e.RunningContainers, "running container", "running containers"))
	}
	if e.VMDisks > 0 {
		parts = append(parts, count(e.VMDisks, "VM disk", "VM disks"))
	}
	if e.RunningVMs > 0 {
		parts = append(parts, count(e.RunningVMs, "running VM", "running VMs"))
	}
	if e.Nodes > 0 {
		parts = append(parts, count(e.Nodes, "node", "nodes"))
	}
	if len(parts) == 0 {
		return "nothing scanned"
	}
	line := humanList(parts)
	if len(e.Runtimes) > 0 {
		line += " on " + humanList(e.Runtimes)
	}
	if e.Windows && e.Linux {
		line += " (Linux and Windows)"
	} else if e.Windows {
		line += " (Windows)"
	}
	return line
}

func count(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func humanList(in []string) string {
	switch len(in) {
	case 0:
		return ""
	case 1:
		return in[0]
	case 2:
		return in[0] + " and " + in[1]
	default:
		return strings.Join(in[:len(in)-1], ", ") + " and " + in[len(in)-1]
	}
}
