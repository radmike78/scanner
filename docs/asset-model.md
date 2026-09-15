# The unified asset model

Source: [`pkg/asset`](../pkg/asset/asset.go).

Every scannable thing resolves to the same `Asset` shape:

| Kind | What it is | How inventory is collected |
| --- | --- | --- |
| `container_image` | OCI image by digest | registry pull, local store |
| `running_container` | live container | `/proc/<pid>/root` (Linux), layer dirs (Windows) |
| `vm_disk` | KubeVirt containerDisk or PVC snapshot | libguestfs, registry hive |
| `running_vm` | live VirtualMachineInstance | inherits inventory from its `vm_disk` |
| `node` | cluster node filesystem | node filesystem walk |

An inventory consumer never needs to know how the rootfs was obtained. That is
the entire reason the model exists: tools that grew container-first and added
VMs later expose the seam everywhere, and every downstream feature then has to
handle two shapes.

## Edges

`Parents` links derived assets: a running container to its image, a running VM
to the snapshot it was scanned from. Two things flow along those edges, in
opposite directions:

- **Findings flow down.** A finding recorded on an image applies to every
  container running it.
- **Evidence and exposure flow up.** A package loaded inside a running container
  is evidence about the image; an internet-facing pod makes its image
  internet-facing for scoring purposes (`Graph.EffectiveExposure`).

Without the second direction, correlation never demotes anything: findings live
on images, runtime observations arrive for containers.

## Package origin

`Origin` distinguishes `image`, `drift` and `guest`:

- **`image`** — present in the immutable layers.
- **`drift`** — present in the live rootfs but not the image. Packages
  `pip install`ed by an entrypoint, mounted ConfigMaps, anything written to the
  writable layer. Image SBOM minus live rootfs SBOM is a finding class almost
  nobody reports, and it is alarming the first time you look at it. Drift
  findings also have no image-rebuild remediation, so the advice differs.
- **`guest`** — from a VM guest filesystem.

## Partial inventory

`Partial` and `Gaps` mark a scan known to be incomplete: an unreadable LUKS
volume, a deadline hit, a Windows node with no sensor. **Suppression decisions
are never made from partial inventory.** An unknown is not a negative.

## Platform

`Platform` carries the Linux distro coordinates and, for Windows, the servicing
coordinates that actually drive matching: build number, Update Build Revision,
edition and servicing channel. Windows vulnerability matching is servicing-state
matching — a cumulative update moves the UBR and supersedes a long tail of KBs
without changing anything a Linux-shaped package extractor would recognise.

## Workload

Exposure, privilege and host-namespace sharing live in the core model rather
than in a label bag, because they are scoring inputs. Exposure is resolved by
the control plane from Service, Ingress and Route objects — never guessed by the
agent from a listening socket.
