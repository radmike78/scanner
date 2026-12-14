package report

import "fmt"

// WorkerEvidence contains only the evaluation process's own measurements.
// An imported copy is still a claim, never proof of local execution.
type WorkerEvidence struct {
	ASLR          string `json:"randomize_va_space,omitempty"`
	ASLRSupported *bool  `json:"aslr_supported,omitempty"`
	ReadOnly      *bool  `json:"read_only_root,omitempty"`
	Hardlinks     *bool  `json:"protected_hardlinks,omitempty"`
	Samples       int    `json:"samples"`
	PeakHeap      uint64 `json:"peak_heap_bytes"`
	PeakTasks     int    `json:"peak_goroutines"`
	Root          *bool  `json:"root"`
	EffectiveCaps *bool  `json:"effective_capabilities"`
	PrivilegeGain *bool  `json:"privilege_gain_allowed"`
	Unfiltered    *bool  `json:"seccomp_filter_absent"`
}

func (a *assessment) worker(v *WorkerEvidence) bool {
	if a.workload.Kind != "evaluation_worker" || (v.Samples != 3 && v.Samples != 8) || v.PeakHeap == 0 || v.PeakTasks < 1 {
		return false
	}
	a.flag("Root identity", v.Root, "Run the processor as an unprivileged user.")
	a.flag("Effective capabilities", v.EffectiveCaps, "Drop all Linux capabilities.")
	a.flag("Privilege gain on exec", v.PrivilegeGain, "Require no-new-privileges.")
	a.flag("Missing seccomp filter", v.Unfiltered, "Keep the runtime seccomp filter enabled. Filter presence does not establish policy strength.")
	a.add("Worker load", "reported", fmt.Sprintf("%d samples · peak Go heap %d bytes · peak goroutines %d", v.Samples, v.PeakHeap, v.PeakTasks), "Sampled once per second. This excludes the database, web service and non-heap memory.")
	return true
}
