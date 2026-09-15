package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Act now",type=integer,JSONPath=`.status.findings.actNow`
// +kubebuilder:printcolumn:name="Coverage",type=string,JSONPath=`.status.coverage.summary`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Scan is one inventory-and-triage run.
type Scan struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ScanSpec   `json:"spec,omitempty"`
	Status ScanStatus `json:"status,omitempty"`
}

// ScanSpec says what to scan and how to judge it.
type ScanSpec struct {
	// Targets is what to inventory. An empty list means everything the
	// operator can see in the cluster.
	// +optional
	Targets []Target `json:"targets,omitempty"`

	// PolicyRef names the Policy used to rank findings. Empty uses the
	// cluster's default Policy, or the built-in weights if none exists.
	// +optional
	PolicyRef string `json:"policyRef,omitempty"`

	// VerifyFixes, when set, opens a FixTest for each act-now finding whose
	// fix the scanner can build and exercise itself. Off by default: building
	// candidate images costs time and disk, and it should be a deliberate
	// choice rather than something a scan starts doing on its own.
	// +optional
	VerifyFixes *VerifyPolicy `json:"verifyFixes,omitempty"`

	// FailOn makes the Scan report Failed when findings land in this bucket,
	// which is what a pipeline gates on.
	// +kubebuilder:validation:Enum=actNow;schedule;never
	// +optional
	FailOn string `json:"failOn,omitempty"`

	// TTLSecondsAfterFinished deletes the Scan and its Job once it has been
	// finished this long. Scan history belongs in the control plane, not in
	// etcd.
	// +optional
	TTLSecondsAfterFinished *int32 `json:"ttlSecondsAfterFinished,omitempty"`
}

// Target is one thing to scan. Exactly one field is set.
type Target struct {
	// Image is an explicit image reference. Prefer a digest: scanning a tag
	// that moved underneath you produces results nobody can reproduce.
	// +optional
	Image string `json:"image,omitempty"`

	// Workloads selects running workloads whose images and live filesystems
	// are scanned.
	// +optional
	Workloads *WorkloadSelector `json:"workloads,omitempty"`

	// Nodes selects node filesystems.
	// +optional
	Nodes *metav1.LabelSelector `json:"nodes,omitempty"`

	// VirtualMachines selects VM guests. It is honoured only where the
	// cluster actually has the VM CRDs; on a cluster without them the operator
	// records a condition saying the target was ignored rather than failing the
	// scan or silently dropping it.
	// +optional
	VirtualMachines *VMSelector `json:"virtualMachines,omitempty"`
}

// WorkloadSelector picks workloads by namespace and label.
type WorkloadSelector struct {
	// +optional
	Namespaces []string `json:"namespaces,omitempty"`
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
	// IncludeRunningFilesystem scans each container's live root as well as its
	// image, which is what surfaces drift: packages installed after start,
	// mounted content, anything written to the writable layer.
	// +optional
	IncludeRunningFilesystem bool `json:"includeRunningFilesystem,omitempty"`
}

// VMSelector picks VM guests to scan from snapshots.
type VMSelector struct {
	// +optional
	Namespaces []string `json:"namespaces,omitempty"`
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
	// SnapshotClass is the VolumeSnapshotClass used to take the point-in-time
	// copy that gets mounted read-only and read.
	// +optional
	SnapshotClass string `json:"snapshotClass,omitempty"`
}

// VerifyPolicy controls automatic fix testing.
type VerifyPolicy struct {
	// MaxConcurrent bounds how many candidate images are built at once.
	// +kubebuilder:default=1
	// +optional
	MaxConcurrent int32 `json:"maxConcurrent,omitempty"`
	// SmokeTest runs inside each candidate. Without one, a fix test proves the
	// image builds, the package changed and the entrypoint survives startup —
	// and the result says exactly that rather than "pass".
	// +optional
	SmokeTest []string `json:"smokeTest,omitempty"`
}

// ScanStatus is what the run found.
type ScanStatus struct {
	// +optional
	Phase string `json:"phase,omitempty"`
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`

	// Estate is what was actually found, which is also what the reports are
	// allowed to talk about: a cluster with no VMs produces no VM wording.
	// +optional
	Estate EstateStatus `json:"estate,omitempty"`

	// Findings counts by what to do about them, not by severity.
	// +optional
	Findings FindingCounts `json:"findings,omitempty"`

	// Coverage bounds how much the ranking can be trusted.
	// +optional
	Coverage CoverageStatus `json:"coverage,omitempty"`

	// DataFreshness is the age of the vulnerability data this scan used. A
	// scan matched against stale data is reported as such rather than as a
	// clean result.
	// +optional
	DataFreshness FreshnessStatus `json:"dataFreshness,omitempty"`

	// BundleRef points at the full result bundle: every finding with its score
	// factors, evidence and provenance.
	// +optional
	BundleRef *ObjectReference `json:"bundleRef,omitempty"`

	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// EstateStatus is the inventory shape.
type EstateStatus struct {
	Images            int32 `json:"images,omitempty"`
	RunningContainers int32 `json:"runningContainers,omitempty"`
	VMDisks           int32 `json:"vmDisks,omitempty"`
	RunningVMs        int32 `json:"runningVMs,omitempty"`
	Nodes             int32 `json:"nodes,omitempty"`
	// Windows is true when any Windows asset was found.
	Windows bool `json:"windows,omitempty"`
}

// FindingCounts is the triage outcome.
type FindingCounts struct {
	Total  int32 `json:"total,omitempty"`
	ActNow int32 `json:"actNow,omitempty"`
	// Scheduled is deliberately not "high severity": it is what the policy
	// says should be planned rather than dropped.
	Scheduled  int32 `json:"scheduled,omitempty"`
	Monitored  int32 `json:"monitored,omitempty"`
	Suppressed int32 `json:"suppressed,omitempty"`
	// Unobserved counts findings on assets no agent watched. Reported next to
	// the others because it bounds what the ranking means.
	Unobserved int32 `json:"unobserved,omitempty"`
	// Drift counts findings on packages that exist at runtime but not in the
	// image — the ones a rebuild will not fix.
	Drift int32 `json:"drift,omitempty"`
}

// CoverageStatus is how much of the estate the runtime sensor watched.
type CoverageStatus struct {
	WorkloadsWatched int32 `json:"workloadsWatched,omitempty"`
	WorkloadsTotal   int32 `json:"workloadsTotal,omitempty"`
	// Summary is the printable form, e.g. "34/44".
	// +optional
	Summary string `json:"summary,omitempty"`
	// Gaps names why coverage is missing, e.g. Windows nodes with no sensor.
	// +optional
	Gaps []string `json:"gaps,omitempty"`
}

// FreshnessStatus is the state of the vulnerability data.
type FreshnessStatus struct {
	SourcesFresh int32 `json:"sourcesFresh,omitempty"`
	SourcesTotal int32 `json:"sourcesTotal,omitempty"`
	// Stale and NeverSynced name the sources that make this scan incomplete.
	// A source that never synced means everything it covers is unscanned,
	// which is not the same as clean.
	// +optional
	Stale []string `json:"stale,omitempty"`
	// +optional
	NeverSynced []string `json:"neverSynced,omitempty"`
}

// ObjectReference points at another object.
type ObjectReference struct {
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	// URI is set when results live outside the cluster.
	// +optional
	URI string `json:"uri,omitempty"`
}

// +kubebuilder:object:root=true

// ScanList is a list of Scans.
type ScanList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Scan `json:"items"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Schedule",type=string,JSONPath=`.spec.schedule`
// +kubebuilder:printcolumn:name="Last run",type=date,JSONPath=`.status.lastScheduleTime`

// ScanSchedule runs a Scan on a cron schedule.
type ScanSchedule struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ScanScheduleSpec   `json:"spec,omitempty"`
	Status ScanScheduleStatus `json:"status,omitempty"`
}

// ScanScheduleSpec is the schedule and the Scan to stamp out.
type ScanScheduleSpec struct {
	// Schedule is a standard cron expression in UTC.
	// +kubebuilder:validation:MinLength=1
	Schedule string `json:"schedule"`
	// Suspend stops new runs without deleting the schedule.
	// +optional
	Suspend bool `json:"suspend,omitempty"`
	// ScanTemplate is the Scan created on each firing.
	ScanTemplate ScanSpec `json:"scanTemplate"`
	// HistoryLimit is how many finished Scans to keep.
	// +kubebuilder:default=3
	// +optional
	HistoryLimit int32 `json:"historyLimit,omitempty"`
}

// ScanScheduleStatus tracks firings.
type ScanScheduleStatus struct {
	// +optional
	LastScheduleTime *metav1.Time `json:"lastScheduleTime,omitempty"`
	// +optional
	Active []ObjectReference `json:"active,omitempty"`
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// ScanScheduleList is a list of ScanSchedules.
type ScanScheduleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ScanSchedule `json:"items"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster

// Policy is how findings are ranked and what may be silenced. It is
// cluster-scoped and versioned in git for the same reason any other policy is:
// a platform team has to be able to review and diff it.
type Policy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec PolicySpec `json:"spec,omitempty"`
}

// PolicySpec mirrors the prioritization engine's policy.
type PolicySpec struct {
	// Weights are the four factors, and they must sum to 1.
	// +optional
	Weights Weights `json:"weights,omitempty"`

	// ActThreshold and ScheduleThreshold bucket the 0..100 score.
	// +kubebuilder:default=70
	// +optional
	ActThreshold int32 `json:"actThreshold,omitempty"`
	// +kubebuilder:default=40
	// +optional
	ScheduleThreshold int32 `json:"scheduleThreshold,omitempty"`

	// TrustVendorStatements consumes VEX. Turning it off is for audits that
	// must see everything; leaving it on is the answer to being asked to fix a
	// CVE the vendor has stated does not apply.
	// +kubebuilder:default=true
	// +optional
	TrustVendorStatements *bool `json:"trustVendorStatements,omitempty"`

	// DemoteUnconfirmedCPEMatches downgrades NVD-only matches on OS vendor
	// packages: the backport-blindness guard.
	// +kubebuilder:default=true
	// +optional
	DemoteUnconfirmedCPEMatches *bool `json:"demoteUnconfirmedCPEMatches,omitempty"`

	// DemoteContested downgrades findings where matching engines disagree for
	// a reason the tool could not explain.
	// +kubebuilder:default=true
	// +optional
	DemoteContested *bool `json:"demoteContested,omitempty"`

	// Engines are the matchers to run. More than one is what makes agreement
	// meaningful; engines that match the same way agree for the same reasons.
	// +optional
	Engines []string `json:"engines,omitempty"`
}

// Weights are the four scoring factors.
type Weights struct {
	// +optional
	Exploit string `json:"exploit,omitempty"`
	// +optional
	Reachability string `json:"reachability,omitempty"`
	// +optional
	Exposure string `json:"exposure,omitempty"`
	// +optional
	Impact string `json:"impact,omitempty"`
}

// +kubebuilder:object:root=true

// PolicyList is a list of Policies.
type PolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Policy `json:"items"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.readySummary`

// Agent is the runtime sensor's configuration.
type Agent struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentSpec   `json:"spec,omitempty"`
	Status AgentStatus `json:"status,omitempty"`
}

// AgentSpec configures the DaemonSets.
type AgentSpec struct {
	// Mode is learn or enforce. A new agent starts in learn: it collects and
	// baselines and routes no alerts, which is what inverts the alert-fatigue
	// curve every runtime tool in this category dies of.
	// +kubebuilder:validation:Enum=learn;enforce
	// +kubebuilder:default=learn
	// +optional
	Mode string `json:"mode,omitempty"`

	// LearnDuration is how long to baseline before enforce becomes available.
	// +kubebuilder:default="336h"
	// +optional
	LearnDuration metav1.Duration `json:"learnDuration,omitempty"`

	// Budget is the ceiling the agent enforces on itself. It is part of the
	// API because "our agent cannot take your fleet down" is a property people
	// should be able to read, set and audit.
	// +optional
	Budget AgentBudget `json:"budget,omitempty"`

	// Linux and Windows configure the two sensors: eBPF on Linux nodes, ETW on
	// Windows nodes. Windows is opt-in because it deploys a HostProcess
	// container, which some clusters forbid.
	// +optional
	Linux *SensorSpec `json:"linux,omitempty"`
	// +optional
	Windows *SensorSpec `json:"windows,omitempty"`
}

// SensorSpec is one platform's DaemonSet configuration.
type SensorSpec struct {
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Tolerations []map[string]string `json:"tolerations,omitempty"`
}

// AgentBudget is the resource ceiling.
type AgentBudget struct {
	// +kubebuilder:default="200m"
	// +optional
	CPU string `json:"cpu,omitempty"`
	// +kubebuilder:default="256Mi"
	// +optional
	Memory string `json:"memory,omitempty"`
	// EventsPerSecond is the point at which the agent starts shedding load —
	// and reporting that it did, so correlation knows not to read silence as
	// absence.
	// +kubebuilder:default=20000
	// +optional
	EventsPerSecond int32 `json:"eventsPerSecond,omitempty"`
}

// AgentStatus reports the fleet.
type AgentStatus struct {
	// +optional
	DesiredNodes int32 `json:"desiredNodes,omitempty"`
	// +optional
	ReadyNodes int32 `json:"readyNodes,omitempty"`
	// +optional
	ReadySummary string `json:"readySummary,omitempty"`
	// LearningUntil is when the baseline is complete enough for enforce mode.
	// +optional
	LearningUntil *metav1.Time `json:"learningUntil,omitempty"`
	// Degraded lists nodes running below full capability: probes that failed
	// to attach, kernels without BTF, ceilings being hit.
	// +optional
	Degraded []string `json:"degraded,omitempty"`
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// AgentList is a list of Agents.
type AgentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Agent `json:"items"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Finding",type=string,JSONPath=`.spec.findingID`
// +kubebuilder:printcolumn:name="Verdict",type=string,JSONPath=`.status.verdict`

// FixTest builds the fixed image and runs it, so a fix is something a team can
// merge rather than a version number in a ticket.
type FixTest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   FixTestSpec   `json:"spec,omitempty"`
	Status FixTestStatus `json:"status,omitempty"`
}

// FixTestSpec is what to build and how to exercise it.
type FixTestSpec struct {
	// ScanRef and FindingID say which finding this is testing.
	ScanRef   ObjectReference `json:"scanRef,omitempty"`
	FindingID string          `json:"findingID"`

	// BaseImage is the image under test. Pin it by digest.
	BaseImage string `json:"baseImage"`
	// Package and FixedVersion are the change to apply.
	// +optional
	Package string `json:"package,omitempty"`
	// +optional
	FixedVersion string `json:"fixedVersion,omitempty"`
	// NewBaseImage rebuilds on a newer base instead of patching in place. It
	// needs SourceContainerfileRef: without the application's own build file a
	// rebase would produce an image with the new base and none of the
	// application.
	// +optional
	NewBaseImage string `json:"newBaseImage,omitempty"`
	// +optional
	SourceContainerfileRef *ObjectReference `json:"sourceContainerfileRef,omitempty"`

	// SmokeTest runs inside the candidate.
	// +optional
	SmokeTest []string `json:"smokeTest,omitempty"`
	// Network gives the candidate a network namespace. Off by default: the
	// candidate is code that changed seconds ago and nobody has reviewed.
	// +optional
	Network bool `json:"network,omitempty"`
}

// FixTestStatus is what the test found.
type FixTestStatus struct {
	// Verdict is pass, pass_with_warnings, incompatible, failed or
	// inconclusive. The last is its own outcome on purpose: reporting a
	// registry timeout as a broken upgrade teaches people to ignore the tool.
	// +optional
	Verdict string `json:"verdict,omitempty"`
	// +optional
	Headline string `json:"headline,omitempty"`
	// CandidateImage is the built image, kept so a human can run it themselves.
	// +optional
	CandidateImage string `json:"candidateImage,omitempty"`
	// ContainerfileRef holds the generated build file. It is the change that
	// closes the finding, so it is an output people are meant to keep.
	// +optional
	ContainerfileRef *ObjectReference `json:"containerfileRef,omitempty"`
	// Symptoms are the recognised failure patterns found in the output, each
	// with what it means.
	// +optional
	Symptoms []string `json:"symptoms,omitempty"`
	// BaselineComparison says whether the candidate behaved like the image it
	// replaces, or why that could not be checked.
	// +optional
	BaselineComparison string `json:"baselineComparison,omitempty"`
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// FixTestList is a list of FixTests.
type FixTestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FixTest `json:"items"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Expires",type=date,JSONPath=`.spec.expiresAt`
// +kubebuilder:printcolumn:name="State",type=string,JSONPath=`.status.state`

// Exception is an accepted risk, with an owner, a justification and an expiry.
// Exceptions that never expire are how teams lie to themselves, so the expiry
// is required and the operator returns expired findings to the queue.
type Exception struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ExceptionSpec   `json:"spec,omitempty"`
	Status ExceptionStatus `json:"status,omitempty"`
}

// ExceptionSpec is what is accepted and why.
type ExceptionSpec struct {
	// RuleID is the CVE or policy rule being accepted.
	// +kubebuilder:validation:MinLength=1
	RuleID string `json:"ruleID"`
	// Package narrows the exception to one component. Empty accepts the rule
	// everywhere the selector matches, which is a bigger decision and should
	// look like one.
	// +optional
	Package string `json:"package,omitempty"`
	// Workloads narrows it to specific workloads.
	// +optional
	Workloads *WorkloadSelector `json:"workloads,omitempty"`

	// Justification is required. "Accepted" with no reason is not an
	// exception, it is a silence.
	// +kubebuilder:validation:MinLength=1
	Justification string `json:"justification"`
	// Source is the document backing it: a vendor VEX URL, a ticket, an
	// architecture decision record.
	// +optional
	Source string `json:"source,omitempty"`
	// Owner is who is accountable when it expires.
	// +kubebuilder:validation:MinLength=1
	Owner string `json:"owner"`
	// ExpiresAt is required.
	ExpiresAt metav1.Time `json:"expiresAt"`
}

// ExceptionStatus tracks the lifecycle.
type ExceptionStatus struct {
	// State is active, expiring or expired.
	// +optional
	State string `json:"state,omitempty"`
	// AffectedFindings is how many findings this exception is currently
	// silencing, so its blast radius is visible rather than assumed.
	// +optional
	AffectedFindings int32 `json:"affectedFindings,omitempty"`
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true

// ExceptionList is a list of Exceptions.
type ExceptionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Exception `json:"items"`
}
