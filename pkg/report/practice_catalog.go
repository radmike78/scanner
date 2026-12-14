package report

import "strings"

// The catalog contains Krino predicates and interpretations, not copies of
// benchmark text. The references identify the scope of each interpretation.
type Guidance struct {
	Publisher string `json:"publisher"`
	Reference string `json:"reference"`
	Revision  string `json:"revision"`
}

type PracticeRule struct {
	ID           string   `json:"id"`
	Revision     string   `json:"revision"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Category     string   `json:"category"`
	Technologies []string `json:"technologies"`
	MinMajor     int      `json:"min_major,omitempty"`
	MaxMajor     int      `json:"max_major,omitempty"`
	Environment  string   `json:"environment,omitempty"`
	Architecture string   `json:"architecture,omitempty"`
	Criticality  string   `json:"criticality,omitempty"`
	When         string   `json:"when,omitempty"`
	Requirement  string   `json:"requirement"`
	Evidence     string   `json:"evidence"`
	Expect       string   `json:"expect"`
	Severity     string   `json:"severity"`
	Confidence   string   `json:"confidence"`
	Consequence  string   `json:"consequence"`
	Action       string   `json:"action"`
	Impact       string   `json:"impact"`
	Verify       string   `json:"verify"`
	Mapping      string   `json:"mapping"`
	Exception    string   `json:"exception"`
	Source       Guidance `json:"source"`
}

const legacyCatalog = "krino.practices/v1.0"
const practiceVersion = "krino.practices/v1.1"

var categories = []string{"hardening", "industry", "vendor", "operations", "performance", "resilience", "recovery", "lifecycle", "compliance"}

func catalog() []PracticeRule { return practiceRules(true) }

func practiceRules(expanded bool) []PracticeRule {
	const pods = "kubernetes k8s running_container openshift nkp"
	const containers = "evaluation_worker container running_container"
	const hosts = "linux rhel ubuntu debian windows_server windows"
	const ai = "ai ai_workload ai_inference"
	const vm = "vmware vsphere vcenter esxi nutanix aos ahv prism nkp openshift_virtualization"
	var rules []PracticeRule
	add := func(id, category, technologies, source, evidence, expect, requirement, severity, title, consequence, action, impact, mapping string) *PracticeRule {
		rules = append(rules, PracticeRule{ID: "KR-" + id, Revision: "1", Category: category, Technologies: strings.Fields(technologies), Source: guidance[source],
			Evidence: evidence, Expect: expect, Requirement: requirement, Severity: severity, Confidence: "medium", Title: title,
			Description: "Evaluate " + title + " within the recorded workload scope.", Consequence: consequence, Action: action, Impact: impact,
			Verify: "Collect fresh " + evidence + " evidence for the same target after the change and retest the affected service.", Mapping: "NIST SP 800-53 Rev. 5 · " + mapping,
			Exception: "Signed, time-limited risk acceptance for this asset and rule revision with a compensating control."})
		return &rules[len(rules)-1]
	}
	add("CTR-1", "hardening", containers, "docker", "root", "false", "mandatory", "high", "Non-root process", "Root access increases the impact of an application compromise.", "Run with a dedicated non-root identity.", "Check write permissions on mounted volumes.", "AC-6")
	add("CTR-2", "hardening", containers, "docker", "privilege_gain", "false", "mandatory", "high", "Privilege escalation restriction", "Child processes may acquire additional privileges.", "Require no-new-privileges.", "Test helpers that rely on elevated access.", "AC-6")
	add("CTR-3", "industry", containers, "docker", "capabilities", "false", "conditional", "medium", "Minimal capabilities", "Additional kernel privileges expand access.", "Drop unused capabilities and justify any remaining ones.", "Some services require specific capabilities.", "AC-6")
	add("CTR-4", "hardening", containers, "docker", "seccomp_filter", "true", "conditional", "medium", "Seccomp filter presence", "Unfiltered calls increase kernel exposure.", "Enable a reviewed runtime seccomp profile.", "Check required system calls. Presence alone does not verify filter strength.", "CM-7")
	add("K8S-1", "hardening", pods, "pss", "host_access", "false", "mandatory", "high", "Baseline host isolation", "Host namespaces, privileged mode or host mounts weaken isolation.", "Remove host access from ordinary application pods.", "System agents may require a separately isolated deployment.", "AC-6")
	add("K8S-2", "industry", pods, "kube", "digest_pinned", "true", "conditional", "medium", "Immutable image references", "Tags can change between deployments.", "Pin images by manifest digest.", "Arrange digest rotation for updates.", "CM-2")
	add("K8S-3", "performance", pods, "resource", "requests", "true", "conditional", "medium", "CPU and memory requests", "Scheduling without resource estimates risks contention.", "Size requests from measured application demand.", "Higher requests can prevent placement.", "SC-6")
	add("K8S-4", "resilience", pods, "probe", "readiness", "true", "conditional", "high", "Readiness probes", "Traffic may reach an unready replica.", "Configure application-specific readiness probes.", "Incorrect thresholds can withdraw healthy endpoints.", "SC-5").When = "serves_traffic"
	add("K8S-5", "operations", pods, "kube", "grants_reviewed", "true", "conditional", "medium", "Service account permissions", "Flagged grants can increase the impact of a compromised workload.", "Review service account grants and remove unintended access.", "Verify required API calls.", "AC-6")
	r := add("OCP-1", "vendor", "openshift", "rh", "privilege_gain", "false", "mandatory", "high", "Restricted-v2 privilege escalation", "An incompatible pod may fail admission.", "Disable privilege escalation for every container.", "Revalidate the entire SCC before rollout.", "CM-6")
	r.MinMajor = 4
	r.MaxMajor = 4
	r.When = "restricted_v2"
	add("OCP-2", "vendor", "openshift_virtualization", "virt", "shared_rwx", "true", "conditional", "high", "Shared storage for VM migration", "A shared-volume migration can stall without writable access from both nodes.", "Validate RWX support for shared persistent VM disks.", "A storage migration may require downtime.", "CP-10").When = "shared_volume_migration"
	add("OCI-1", "industry", "container_image oci_image", "slsa", "provenance_verified", "true", "conditional", "high", "Image provenance verification", "Artifact origin can remain unverified.", "Validate the digest and builder identity against trusted provenance.", "Establish trusted build identities before enforcement.", "SR-4")
	add("CI-1", "industry", "ci_cd supply_chain", "slsa", "provenance_verified", "true", "conditional", "high", "Build provenance verification", "Consumers cannot establish artifact origin.", "Validate the digest and builder identity against trusted provenance.", "Changing release gates can block delivery.", "SR-4")
	add("DEB-1", "lifecycle", "debian", "debian", "version", "debian_lts", "conditional", "high", "Debian release and LTS window", "Public LTS coverage has a limited duration.", "Review LTS coverage and migrate or document extended support.", "Check architecture and package exclusions.", "SA-22")
	add("UBU-1", "lifecycle", "ubuntu", "ubuntu", "version", "ubuntu_standard", "conditional", "high", "Ubuntu standard maintenance", "Standard maintenance excludes some older releases.", "Review Ubuntu Pro entitlement or upgrade.", "Check package scope and upgrade paths.", "SA-22")
	add("RHEL-1", "vendor", "rhel", "rhel", "stream_reviewed", "true", "conditional", "medium", "RHEL stream entitlement review", "Minor streams can have different update windows.", "Check release lock, application streams and support entitlements.", "Test the next compatible stream before migration.", "SA-22")
	for _, pair := range [][2]string{{"2016", "win"}, {"2019", "win19"}, {"2022", "win22"}, {"2025", "win25"}} {
		r := add("WIN-"+pair[0], "lifecycle", "windows_server", pair[1], "version", "windows_extended", "conditional", "high", "Windows Server "+pair[0]+" extended support", "Updates can stop at the extended support boundary.", "Confirm edition, service channel and applicable support extensions.", "Validate domain, driver and role compatibility.", "SA-22")
		r.MinMajor = major(pair[0])
		r.MaxMajor = r.MinMajor
	}
	add("OS-1", "operations", hosts, "nist53", "patch_current", "true", "conditional", "high", "Vendor patch currency", "Unresolved updates extend exposure.", "Check vendor advisories and deploy approved fixes.", "Plan maintenance and verify application compatibility.", "SI-2")
	add("OS-2", "lifecycle", hosts, "nist53", "os_supported", "true", "unsupported", "high", "Supported operating system", "Vendor updates may no longer be available.", "Verify entitlement and migrate unsupported releases.", "Test dependent applications and back up data.", "SA-22")
	add("VM-1", "lifecycle", vm, "nist53", "supported", "true", "unsupported", "high", "Platform support status", "Unsupported infrastructure may lose fixes and incident support.", "Verify product support and plan a supported upgrade path.", "Check guest and management interoperability before upgrades.", "SA-22")
	add("VM-2", "operations", vm, "nist53", "compatibility_reviewed", "true", "conditional", "medium", "Interop matrix review", "Unverified component combinations may interrupt upgrades.", "Check the vendor matrix for the exact versions and hardware.", "Coordinate hypervisor, management and guest updates.", "CM-8")
	add("NTX-1", "vendor", "nutanix aos ahv prism nkp", "nutanix", "compatibility_reviewed", "true", "conditional", "medium", "Nutanix interoperability review", "Unverified software combinations may affect vendor support.", "Check the vendor matrix for the exact versions and hardware.", "Coordinate upgrades across products.", "CM-8")
	add("AD-1", "hardening", "active_directory", "ms", "separate_admin", "true", "conditional", "high", "Separate administrative identities", "Day-to-day use of privileged accounts exposes directory control.", "Use dedicated administrative identities.", "Check privileged workflows and emergency access.", "AC-6")
	add("DB-1", "recovery", "postgresql database storage", "nist53", "restore_tested", "true", "conditional", "high", "Recovery exercise", "Backups may be unusable when needed.", "Restore a backup in isolation and check data integrity.", "Reserve isolated capacity and protect restored data.", "CP-9")
	pg := add("PG-1", "vendor", "postgresql", "pg", "backups", "true", "mandatory", "high", "PostgreSQL backup coverage", "Loss of the primary may cause irreversible data loss.", "Establish regular database backups and verify recovery.", "Size backup I/O and retention.", "CP-9")
	pg.MinMajor, pg.MaxMajor = 17, 17
	add("PG-2", "lifecycle", "postgresql", "pgpolicy", "version", "pg_support", "unsupported", "high", "Upstream major release support", "Community fixes stop after the final upstream release.", "Plan a supported major upgrade or document separate extended support.", "Rehearse extension compatibility, restore and cutover.", "SA-22")
	add("PG-3", "hardening", "postgresql", "pgssl", "tls_required", "true", "conditional", "high", "Protected client sessions", "Cleartext connections expose client traffic.", "Require TLS for remote connections and validate trust.", "Migrate incompatible clients before enforcing.", "SC-8").When = "remote_clients"
	add("AWS-1", "vendor", "aws", "aws", "human_mfa", "true", "conditional", "high", "Human access MFA", "Password theft can expose cloud resources.", "Require MFA for interactive identities.", "Plan account recovery and identity federation.", "IA-2").When = "human_access"
	add("AZ-1", "vendor", "azure", "azure", "secure_transfer", "true", "conditional", "high", "Azure storage secure transfer", "Clients may send unencrypted data.", "Require secure transfer on the storage account.", "Update older clients before enforcing.", "SC-8").When = "storage_account"
	add("GCP-1", "vendor", "gcp", "gcp", "public_access_prevention", "true", "conditional", "high", "Private bucket access", "Public grants can expose private objects.", "Enforce effective public access prevention.", "Review public distribution dependencies.", "AC-3").When = "private_bucket"
	add("NET-1", "resilience", "network storage", "nist53", "redundant_paths", "true", "conditional", "high", "Path redundancy", "A single path failure may interrupt service.", "Test independent paths and failover.", "Schedule a controlled failover window.", "CP-8").Criticality = "critical"
	add("AI-1", "hardening", ai, "owasp", "authentication", "true", "mandatory", "high", "Private inference API authentication", "Unrestricted callers can use protected models.", "Enforce authentication at the service boundary.", "Provision credentials for authorized clients.", "IA-2").When = "public"
	add("AI-2", "industry", ai, "owasp", "tls_required", "true", "conditional", "high", "Inference API transport protection", "Requests and responses could be intercepted.", "Require encrypted transport to the endpoint.", "Verify client trust and certificate rotation.", "SC-8")
	add("GPU-1", "vendor", ai+" gpu", "nvidia", "driver", "cuda_branch", "conditional", "high", "CUDA driver branch floor", "An older branch may prevent CUDA initialization.", "Check the CUDA release notes and select a compatible driver.", "Drain GPU jobs before driver changes. A branch check cannot establish full compatibility.", "CM-8")
	add("OPS-1", "operations", "service", "nist53", "monitoring", "true", "conditional", "medium", "Operational monitoring", "Outages may go unnoticed.", "Verify service telemetry and alert ownership.", "Tune alerts before paging operators.", "SI-4").Environment = "production"
	add("OPS-2", "performance", "service", "resource", "capacity_review", "true", "optional", "low", "Capacity review", "Overcommit can delay requests.", "Review resource requests against recent load.", "Check scheduling and cost before resizing.", "SC-6").When = "pod"
	add("GRC-1", "compliance", "service", "nist53", "control_review", "manual", "conditional", "medium", "Control applicability review", "Automated observations cannot establish compliance.", "Obtain an authorized review of control applicability.", "Coordinate with control owners.", "CA-2")
	if !expanded {
		return rules
	}
	add("CTR-5", "hardening", containers+" kubernetes k8s openshift nkp", "docker", "read_only_root", "true", "conditional", "medium", "Read-only root filesystem", "A writable base layer permits unexpected application changes.", "Mount the root filesystem read-only and isolate writable paths.", "Test scratch space, logs and runtime caches.", "CM-7")
	add("OCI-2", "hardening", "oci_image container_image", "oci", "default_root", "false", "conditional", "high", "Explicit non-root Linux image user", "An unspecified or root user can leave the process privileged by default.", "Set a nonzero UID in the Linux image and confirm the deployed identity.", "Recheck volume ownership and runtime overrides.", "AC-6").When = "linux_image"
	add("K8S-6", "hardening", pods, "pss", "non_root", "true", "mandatory", "high", "Restricted non-root declaration", "A container can inherit an image root user.", "Set runAsNonRoot at pod level and remove false overrides.", "Images with unresolved users may fail to start.", "AC-6").When = "restricted_linux"
	add("K8S-7", "hardening", pods, "pss", "cap_limit", "true", "mandatory", "high", "Restricted Linux capability set", "Unexpected capabilities or omitted drops can violate admission policy.", "Drop ALL and only add NET_BIND_SERVICE if necessary.", "Test port binding and auxiliary containers.", "AC-6").When = "restricted_linux_122"
	add("K8S-8", "operations", pods, "kube", "token_automount", "false", "conditional", "medium", "Unused service account token", "Workloads without API duties can receive unnecessary credentials.", "Disable token automount for pods without API duties.", "Check sidecars and explicit projections separately.", "AC-6").When = "no_api_access_needed"
	r = add("OCP-3", "vendor", "openshift", "rh", "cap_limit", "true", "mandatory", "high", "Restricted-v2 admitted capabilities", "Unexpected capabilities can invalidate the selected SCC.", "Drop ALL and only add NET_BIND_SERVICE if necessary.", "Assess admitted pods including init and ephemeral containers.", "AC-6")
	r.When, r.MinMajor, r.MaxMajor = "restricted_v2", 4, 4
	r = add("OCP-4", "performance", "openshift_virtualization", "virt", "post_copy", "false", "conditional", "high", "Critical VM migration mode", "Post-copy page transfers can degrade performance for critical guests.", "Test pre-copy convergence and disable post-copy for critical guests.", "Migration can time out under high memory churn.", "SC-6")
	r.When, r.MinMajor, r.MaxMajor, r.Criticality = "live_migration", 4, 4, "critical"
	r = add("OCP-5", "resilience", "openshift_virtualization", "virt", "migration_network", "true", "conditional", "medium", "Migration network separation", "Migration traffic can saturate the primary network.", "Provide a dedicated secondary network for migration.", "Check attachment and bandwidth across eligible nodes.", "SC-5")
	r.When, r.MinMajor, r.MaxMajor = "live_migration", 4, 4
	const linux = "linux linux_host rhel ubuntu debian evaluation_worker"
	add("LIN-1", "hardening", linux, "linuxkernel", "randomize_va_space", "full_aslr", "conditional", "high", "Heap address randomization", "Partial address randomization leaves a more predictable heap.", "Test a randomize_va_space setting of 2 on supported kernels.", "Check legacy binaries and architecture support.", "SI-16").When = "aslr_supported"
	add("LIN-2", "hardening", linux, "linuxfs", "protected_hardlinks", "true", "conditional", "medium", "Kernel hard link restrictions", "Unrestricted hard links can cross file ownership boundaries.", "Enable fs.protected_hardlinks on supported Linux kernels.", "Test shared file and package maintenance workflows.", "AC-6")
	r = add("VSP-1", "resilience", "vsphere", "vmha", "admission_control", "true", "conditional", "high", "HA admission control", "New reservations could consume the cluster failover reserve.", "Enable admission control and size a failover policy against peak demand.", "Capacity checks may block power-on or migration.", "CP-2")
	r.MinMajor, r.MaxMajor, r.When = 7, 9, "ha_enabled"
	r = add("VSP-2", "lifecycle", "vsphere", "vmtoolsstat", "tools_incompatible", "false", "unsupported", "high", "VMware Tools compatibility", "A blocked or incompatible Tools release impairs guest integration.", "Select a supported Tools release for the guest and host pair.", "Plan guest service interruption and verify after reboot.", "SA-22")
	r.MinMajor, r.MaxMajor, r.When = 7, 9, "tools_managed"
	r = add("ESX-1", "hardening", "esxi", "lock", "lockdown", "true", "conditional", "high", "Managed host lockdown", "Direct management paths may bypass centralized policy.", "Review lockdown mode with the vCenter and break-glass owners.", "Validate recovery access before restricting direct administration.", "AC-3")
	r.MinMajor, r.MaxMajor, r.When = 7, 9, "central_only"
	r = add("VC-1", "recovery", "vcenter", "backup", "backup_enabled", "true", "conditional", "high", "Appliance backup schedule", "A disabled schedule leaves gaps in appliance recovery points.", "Enable an appliance schedule and verify a completed backup and test restore.", "Check target capacity, access and retention.", "CP-9")
	r.MinMajor, r.MaxMajor, r.When = 7, 9, "scheduled_backup_required"
	r = add("NKP-1", "lifecycle", "nkp", "nutanix", "newer_families", "nkp_maintenance", "conditional", "high", "NKP upgrade family maintenance", "An older family may only receive troubleshooting or be out of service.", "Check the current release list and plan a supported sequential upgrade.", "Confirm compatible Kubernetes versions, current patch level and restore procedures.", "SA-22")
	r.MinMajor, r.MaxMajor = 2, 2
	add("AOS-1", "resilience", "aos", "aos", "nodes", "rf3_nodes", "mandatory", "high", "RF3 cluster node floor", "RF3 needs room for five metadata replicas.", "Provide at least five eligible nodes and validate failure domains before RF3.", "Rebalance load and check usable capacity.", "CP-2").When = "rf3"
	add("AHV-1", "resilience", "ahv", "ahvha", "ha_guarantee", "true", "conditional", "high", "Reserved AHV restart capacity", "Best-effort placement can leave guests stopped after host loss.", "Enable HA Guarantee after sizing host failure reserves.", "Admission capacity falls as memory is reserved.", "CP-10").When = "guaranteed_restart_required"
	add("PC-1", "recovery", "prism", "prism", "pc_backup_target", "true", "conditional", "high", "Prism Central replication target", "Losing the managing cluster can interrupt centralized recovery.", "Configure a supported Prism Element backup target and test recovery.", "Confirm target independence and replication reachability.", "CP-9").When = "pc_cluster_backup"
	r = add("PG-4", "resilience", "postgresql", "pgwal", "fsync", "true", "mandatory", "high", "PostgreSQL durable writes", "Disabling fsync risks corruption following a system crash.", "Enable fsync and follow PostgreSQL guidance to flush dirty buffers safely.", "Measure write latency and confirm storage flush guarantees.", "SI-7")
	r.MinMajor, r.MaxMajor, r.Environment = 17, 17, "production"
	r = add("AD-2", "recovery", "windows_server active_directory", "ad2", "system_state_backup", "true", "conditional", "high", "Domain controller system state", "File copies alone can omit directory recovery data.", "Back up system state and rehearse an isolated directory restore.", "Protect backups as privileged credentials.", "CP-9")
	r.MinMajor, r.MaxMajor, r.When = 2016, 2025, "domain_controller"
	add("GPU-2", "resilience", ai+" gpu", "nv", "ecc_current", "true", "conditional", "high", "Active GPU memory protection", "Pending ECC changes do not protect a running workload.", "Check the active ECC mode on each required NVIDIA device.", "Schedule reboot if necessary and recheck memory capacity.", "SI-13").When = "nvidia_ecc_required"
	add("AWS-2", "recovery", "aws", "aws2", "versioning", "true", "conditional", "high", "S3 object versions", "Overwrites can remove an object recovery point.", "Enable versioning on applicable general purpose buckets.", "Budget for noncurrent versions and retention.", "CP-9").When = "s3_version_recovery"
	add("AZ-2", "recovery", "azure", "az2", "blob_soft_delete", "true", "conditional", "high", "Azure blob recovery window", "Deletion can remove a blob before an operator can recover it.", "Enable blob soft delete and set the recovery window.", "Test container recovery separately and review storage cost.", "CP-9").When = "blob_recovery"
	add("GCP-2", "recovery", "gcp", "gcp2", "soft_delete", "true", "conditional", "high", "Cloud Storage deletion protection", "Removed objects can become permanently inaccessible.", "Configure bucket soft delete retention for the required recovery window.", "Confirm lifecycle costs and retention obligations.", "CP-9").When = "object_recovery"
	add("CI-2", "hardening", "ci_cd supply_chain", "ci2", "actions_pinned", "true", "conditional", "high", "Immutable external action references", "A mutable reference may change code running in the build.", "Pin reviewed external GitHub actions to full commit IDs.", "Schedule review of upstream security updates.", "CM-14").When = "external_github_actions"
	add("NET-2", "recovery", "network storage", "nist53", "config_restore", "true", "conditional", "high", "Configuration recovery exercise", "Data backups alone may omit network paths and storage configuration.", "Restore a protected configuration copy in isolation and verify connectivity.", "Coordinate firmware compatibility and avoid production address collisions.", "CP-9").When = "managed_configuration"
	return rules
}

// Source revisions identify the public documents consulted, not runtime downloads.
var guidance = map[string]Guidance{
	"pss":         {"Kubernetes", "https://kubernetes.io/docs/concepts/security/pod-security-standards/", "2026-12-14 sha256 74cd021e15e1e406ce0e365d7d789a69c38a0c015326aa52a34f2b13e8664314"},
	"kube":        {"Kubernetes", "https://kubernetes.io/docs/concepts/security/security-checklist/", "2026-12-14 sha256 c901c63de06d8d93a3fbe766aaf47e12400a9fef932054ab4a36f445116adf72"},
	"resource":    {"Kubernetes", "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/", "2026-12-14 sha256 4c346ba3895f649bda7fafb50aed242d484b2a4db5e81a1570f1580911296e72"},
	"probe":       {"Kubernetes", "https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/", "2026-12-14 sha256 13029855b4e115b9681d2c6573f8c1c310e50596b59f3735c221fd5028bbdc9f"},
	"pg":          {"PostgreSQL 17", "https://www.postgresql.org/docs/17/backup.html", "2026-12-14 sha256 786f455a34a772c390bd2b4a665e77c4aaa938f8b003e5178ae222227c77d936"},
	"pgpolicy":    {"PostgreSQL", "https://www.postgresql.org/support/versioning/", "2026-12-14 sha256 c21f014c207f84a65390f484ebdd728b084b647a6228221f313ab6346c11bbc5"},
	"pgssl":       {"PostgreSQL 17", "https://www.postgresql.org/docs/17/ssl-tcp.html", "2026-12-14 sha256 63a728ff8533fa0e653384c92e1ba34d854a5ff13551a3e559f8b7e998efd25f"},
	"nist53":      {"NIST SP 800-53 Rev 5.2.0", "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json", "2026-12-14 sha256 64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb"},
	"owasp":       {"OWASP", "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html", "2026-12-14 sha256 28587f07987d882e045204e42c7235d390af5ec0181ee8c6b197748f3ca87c4d"},
	"docker":      {"OWASP", "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html", "2026-12-14 sha256 f7d0cb2a35bf5b7fed52c656bcedc24a3cc74032a88ccc04a882d6567bcc0f58"},
	"aws":         {"AWS", "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html", "2026-12-14 sha256 5835fb2d2ff0818ce69cef1211050e459a1a04001acfa47b328a39af72be1c87"},
	"azure":       {"Microsoft", "https://learn.microsoft.com/en-us/azure/storage/common/storage-require-secure-transfer", "2026-12-14 sha256 f0a88bb3c498e2ba774031abca082021d9f496033a280977577aea7a2507a169"},
	"ms":          {"Microsoft", "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory", "2026-12-14 sha256 006ecebab8152c382306faaf93aa82c2341180214f80cd80189b4b4678a4f1f5"},
	"gcp":         {"Google Cloud", "https://cloud.google.com/storage/docs/public-access-prevention", "2026-12-14 sha256 ee3f70d454bc629b115ad896a53c94a01f91dcd8b0da545eb7721aa05a2e4a55"},
	"rh":          {"Red Hat OpenShift 4.18", "https://docs.redhat.com/en/documentation/openshift_container_platform/4.18/html/authentication_and_authorization/managing-pod-security-policies", "2026-12-14 sha256 2f6d50524ee21832dbfeda742ea599f5375252a5345110406279a72200e192f7"},
	"virt":        {"Red Hat OpenShift Virtualization 4.18", "https://docs.redhat.com/en/documentation/openshift_container_platform/4.18/html/virtualization/live-migration", "2026-12-14 sha256 a594e7d1517b502201afd11c9a2fe9015f2e6924a4a8906b24989da0b6b02263"},
	"nvidia":      {"NVIDIA", "https://docs.nvidia.com/deploy/cuda-compatibility/minor-version-compatibility.html", "2026-12-14 sha256 47e2fdefb6e9e955783bd3c22ee82d61bf0a00fbb0e4a23c86f9dc245a16bd54"},
	"slsa":        {"SLSA 1.1", "https://slsa.dev/spec/v1.1/requirements", "2026-12-14 sha256 a66a1ec6bda2c2ad2860f8464de9933d27ecce79867f8348ccfa9ec1b6579c18"},
	"nutanix":     {"Nutanix", "https://www.nutanix.com/support-services/product-support/support-policies-and-faqs", "2026-12-14 sha256 98345465760feaf7414c3c0849deaf2f69da35f1830fc9fe473fd1637774c69b"},
	"win":         {"Microsoft", "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016", "2026-12-14 sha256 d2dea7a23a7052ca8962fdfc76c80b616dd18ad8e27f543e2d202774e6a82855"},
	"win19":       {"Microsoft", "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019", "2026-12-14 sha256 a97103fccea38f4b9a6d575562abf827f05a93eef13ce7b2ad5a46df933d8d8a"},
	"win22":       {"Microsoft", "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022", "2026-12-14 sha256 39fe550d0535767025fe8f85ab30609dc089412033bee93a6c59c38640758d3a"},
	"win25":       {"Microsoft", "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025", "2026-12-14 sha256 e59aefe1498fbe2fe30c051dca8e38f2c87a22e7e108958f2ec66042c0f39bc0"},
	"debian":      {"Debian", "https://www.debian.org/releases/", "2026-12-14 sha256 3384265ee4f186ff847bdec4b6e2997a17c87a8ff14518361501afc9968e95db"},
	"ubuntu":      {"Canonical", "https://ubuntu.com/about/release-cycle", "2026-12-14 sha256 bd7114ae842607cb82c5401ac8dff11e920fd68a013ca3039c381e89d2b4723c"},
	"rhel":        {"Red Hat", "https://access.redhat.com/support/policy/updates/errata", "2026-12-14 sha256 2c30afb9a1d8a1909671e8800ffc4e235c7ef744717264c5023e41248d28f3ea"},
	"oci":         {"OCI image 1.1.1", "https://raw.githubusercontent.com/opencontainers/image-spec/v1.1.1/config.md", "2026-12-14 sha256 0504e056297a41dd14cf2ec276d53fab4321d2b08a3e7fd98b2f87792f3f0a57"},
	"linuxkernel": {"Linux 6.12", "https://docs.kernel.org/6.12/admin-guide/sysctl/kernel.html", "2026-12-14 sha256 ac5b4972e101a2d729bbdc169291ffa021d927ba3779514d83657e23f3641a6d"},
	"linuxfs":     {"Linux 6.12", "https://docs.kernel.org/6.12/admin-guide/sysctl/fs.html", "2026-12-14 sha256 719c217c4a656222d6fdc74e8cf0923b859f0ae8e1b71efa22973b353aece14e"},
	"vmha":        {"Broadcom", "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.cluster.DasConfigInfo.html", "2026-12-14 sha256 213e3267de7e4decf74034c1d27af73e04905497de9ae9048a8177855f346f26"},
	"vmtoolsstat": {"Broadcom", "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.vm.GuestInfo.ToolsVersionStatus.html", "2026-12-14 sha256 8f5fbff93bf03a20794f748c88b9f08348c1edc8dc055afca717afae286596f4"},
	"lock":        {"Broadcom", "https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.host.HostAccessManager.LockdownMode.html", "2026-12-14 sha256 6cd4dddf4490fc380212aa764c05e20bfc53b0ba267c8ff70d7bab008d14518f"},
	"backup":      {"Broadcom", "https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/appliance/recovery/backup/schedules/get/", "2026-12-14 sha256 5fbe3cc3250142d1274e737d5f593a3bbf2f108dafaef10aaa8b58f7b5ddeff5"},
	"aos":         {"Nutanix Cloud Bible", "https://www.nutanixbible.com/4i-book-of-aos-data-resilience-and-ha.html", "2026-12-14 sha256 8ee2c3fc84c87cac2dd28679c3dac8ea31868f199fbe9c365a8de305e2e2c9d5"},
	"prism":       {"Nutanix Cloud Bible", "https://www.nutanixbible.com/3e-book-of-prism-pc-backup.html", "2026-12-14 sha256 f8047cb7058df03cee259d2986c25f8022c2d93bf7243fdf4d3db07938425ef0"},
	"ahvha":       {"Nutanix Cloud Bible", "https://www.nutanixbible.com/5b-book-of-ahv-how-it-works.html", "2026-12-14 sha256 301de7231d61c456051a6304519321d23b50bb04d8ba53d94258578186b6d8c9"},
	"pgwal":       {"PostgreSQL 17", "https://www.postgresql.org/docs/17/runtime-config-wal.html", "2026-12-14 sha256 f98bb00fa15fc5d4436d32dc7a819613abf02cae62fd2774f6db5d9a862d0051"},
	"ad2":         {"Microsoft", "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-backing-up-system-state", "2026-12-14 sha256 ef8f266059d15deec2c58cbad4e00d449f1880ce4d01350b045d808ab750fbf9"},
	"nv":          {"NVIDIA", "https://docs.nvidia.com/deploy/nvidia-smi/index.html", "2026-12-14 sha256 94d1737cdff11b5ef89b121e97365706feeb8ccc18978fecec571bdbbe6ec9ed"},
	"aws2":        {"AWS", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html", "2026-12-14 sha256 831ac772026abab1b84e37b54ba0a85b4b22225fc390ed450d03c81695517254"},
	"az2":         {"Microsoft", "https://learn.microsoft.com/en-us/azure/storage/blobs/soft-delete-blob-overview", "2026-12-14 sha256 63a96a0b66a8d5d8cdd9cfffec2f2f1e14a6b392df8e1112edccc8789310beac"},
	"gcp2":        {"Google Cloud", "https://cloud.google.com/storage/docs/soft-delete", "2026-12-14 sha256 d4a84d2e2eb038459d3ebda5710e0585decd7bddc0f694ece42f26e7d83058eb"},
	"ci2":         {"GitHub", "https://docs.github.com/en/actions/reference/security/secure-use", "2026-12-14 sha256 1494d8309fbde97c07a24c8532e0365c21497c2590d5be053325508bb9b5f7ad"},
}
