# Windows containers and Windows VMs

Windows is a first-class target, not a port. It roughly doubles the VM-side work
because almost nothing transfers: no package database, no distro advisories, no
eBPF, and a servicing model where the thing that fixes a CVE is a cumulative
update rather than a package version.

## Inventory

Three extractors, kept separate because they answer different questions:

| Type | Source | What it tells you |
| --- | --- | --- |
| `windows-update` | CBS packages under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing` | which KBs are installed, and which are superseded |
| `windows-component` | WinSxS component manifests and file versions | the file-version level MSRC advisories resolve against |
| `msi` | Windows Installer database and uninstall keys | third-party products (runtimes, agents, apps) |

Plus `Platform.Build`, `Platform.UBR`, `Platform.Edition` and
`Platform.ServicingChannel`, because MSRC advisories are scoped by build,
revision and SKU.

**Superseded KBs matter.** A KB that is absent because a later cumulative update
replaced it is not a missing patch. Treating it as one is the Windows equivalent
of backport blindness, and it is why `Package.Superseded` is in the model rather
than derived later.

## Windows containers

- **Images:** identical path to Linux — OCI distribution pull. The layers just
  contain a Windows filesystem, and the extractors above run against the
  offline registry hives inside them.
- **Running containers:** there is no `/proc/<pid>/root`. A live Windows
  container is reached through its scratch and layer directories on the node
  (`ProgramData\containerd\...` or Docker's `windowsfilter`), collected as
  `windows_layer`. Drift detection works the same way: image inventory minus
  live inventory.
- **Base image size and servicing:** Windows base images are updated as whole
  tags. Remediation advice is "rebuild on a newer base tag", never "patch in
  place" — the reporter says exactly that for Windows servicing findings.

## Windows VM guests

Same three access paths as Linux guests, with a different reader at the end. The
API object names below are KubeVirt's, which is the VM layer this integrates
with on both upstream Kubernetes and its distributions:

1. **containerDisk VMs** — the VHDX/qcow2 ships inside an OCI image. The
   existing image puller retrieves it; detect the layout and open the disk from
   the extracted layer.
2. **PVC/DataVolume VMs** — CSI `VolumeSnapshot` → temporary PVC → mounted
   read-only in a scanner Job. libguestfs reads NTFS fine; budget time for
   `/dev/kvm` availability (without it, emulation makes scans crawl), and for
   BitLocker-encrypted volumes, which need the recovery key or are simply out of
   reach and must be reported as a gap rather than scanned as clean.
3. **Live VMs** — `qemu-guest-agent` exposes OS identity through the KubeVirt
   API but no usable inventory. Snapshot-and-scan is the answer.

Registry hives are read offline from the mounted filesystem (`registry_hive`
collector): `SOFTWARE` for servicing and installed products, `SYSTEM` for
configuration checks.

## Matching

MSRC's CVRF/CSAF documents are the authoritative feed, the way Red Hat's CSAF is
for RHEL and UBI. They carry what NVD cannot: which KB fixes a CVE on which
build, and what supersedes what. NVD/CPE matching against Windows components is
kept as a fallback and is explicitly demoted when it is the only source
(`nvdOnlyVendorManaged`), for the same reason it is demoted on rpm and deb.

## Runtime

ETW on Windows nodes, not eBPF — see [agent.md](agent.md). Until a Windows
sensor is deployed, Windows assets report `unobserved` and **nothing is demoted
for lack of runtime evidence**. The shipped Windows example bundle exercises
exactly that case, and a test asserts it.

## Configuration auditing

CIS Microsoft Windows Server benchmarks via SCAP content where available, plus
registry-based checks read from the same offline hives. Windows container
specifics (running as ContainerAdministrator, host process containers) belong in
the Kubernetes policy set rather than the OS one.
