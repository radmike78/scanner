# Choose an evaluation

All tracks share Krino's existing authorization, role isolation and evidence checks. Publication and production deployment remain disabled.

| Track | Available today | Evidence needed to advance |
|---|---|---|
| Local demonstration | Rootless quickstart, local sign-in, synthetic sample, authorized report import and review | Run doctor and verify readiness on your host. No external feed or runner needed. |
| Functional engineering evaluation | Partial. Registry transfer on approved lab inputs, selectable engines, isolated Python construction, [signed one-shot checks](oci-assembly.md#check-a-one-shot-application-offline), paired synthetic scans and recovery records | Bind the same registry manifest to a current signed job, original and candidate inventories, feed versions, independent reports and recovery. The two public labs have different inputs. |
| Customer evaluation release | Held. [Scanner media](approved-images.md#install-scanner-media-offline) and [private project enrollment](project-build.md#install-reviewed-material) support bounded offline profiles. Runtime and feed approval remain separate | Repeat from a clean supported workstation with owner-authorized media and registry. Demonstrate one continuous console session across roles with a signed final disposition and recovery evidence. Record cost and manual interventions. |
| Enterprise production release | Unqualified | [All 17 gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates) require the stated site evidence and signatures. |

## A private workstation is sufficient for the demo

Use a dedicated unprivileged account on an updated x86-64 Linux desktop with systemd, two available CPUs, 4 GiB RAM including 2 GiB available, 4 GiB free in Podman storage for the cold build and separate temporary space. Use a local browser. No cloud service, GitHub secret or GPU is required. Choose the prerequisites for your host. Use administrator access only for installing packages. Run Krino as the user who will own the evaluation.

### Fedora Workstation

Use a current DNF-based x86-64 installation. Keep SELinux enforcing. The hosted Podman checks used Ubuntu. Fedora validation is pending.

```sh
sudo dnf install git python3 podman /usr/bin/newuidmap /usr/bin/newgidmap fuse-overlayfs passt container-selinux ca-certificates openssl tar gzip zstd diffutils
```

If the packages are already present, go straight to the checks below. The paths in the DNF command select the packages providing the subordinate ID tools. On Atomic desktops such as Silverblue and Kinoite, check the host prerequisites before considering any package changes. Do not run the launcher in a toolbox or point it at a remote socket.

### Windows and macOS hosts

Use a dedicated x86-64 Linux guest with systemd and a desktop browser, for example Fedora Workstation on an x86-64 host. Give the guest the resources above, store the checkout on the guest filesystem and follow the Linux instructions inside it. Open the loopback address in the guest browser. Keep registry credentials, operator keys and container storage out of shared folders. Do not expose the console on a network interface.

The launcher relies on local Linux UID mappings, cgroups and Podman storage paths. A native Windows or macOS shell with a remote Podman client is outside this procedure. WSL, Podman Machine and ARM or emulated hosts have no validation claim. For Apple silicon or Windows on ARM, use a separate supported x86-64 Linux workstation or private desktop and open the browser there.

### Ubuntu 24.04

```sh
sudo apt-get update
sudo apt-get install git python3 podman uidmap fuse-overlayfs slirp4netns ca-certificates openssl tar gzip zstd diffutils
```

### Check the host and start from a Git checkout

Run these commands in a regular login session. For the [signed evaluation archive](evaluation-distribution.md), use its verified installer instead of cloning a second checkout.

```sh
grep "^$(id -un):" /etc/subuid /etc/subgid
podman info --format '{{.Host.Security.Rootless}} {{.Host.CgroupVersion}}'
git clone https://github.com/radmike78/scanner.git
cd scanner
./quickstart.sh doctor
./quickstart.sh demo
./quickstart.sh status
```

Expect true and v2. If either subordinate mapping is missing, the administrator must allocate a distinct unused range of 65,536 IDs in each file using usermod --add-subuids FIRST-LAST --add-subgids FIRST-LAST USER and start a fresh login. Do not reuse another user's range. Doctor checks mappings, delegated CPU, memory and PID controllers, storage and CPU availability. It reports volume presence without authenticating the contents. The first build requires the pinned image sources and Go module mirrors in [the installation guide](evaluation.md). Allow HTTPS to approved sources or use an approved local mirror. A pre-staged disconnected installation is a separate qualification.

Expect a ready message and http://localhost:8080. Use the generated key in a private terminal. Use `./quickstart.sh reviewer` and a separate browser profile for local review. The sample is synthetic. PostgreSQL initializes locally with no exposed port. Use `./quickstart.sh logs` on failure and `./quickstart.sh stop` to preserve data. Export the evidence first. Only when explicitly retiring the demonstration use `./quickstart.sh uninstall --yes` to remove its state. Lifecycle commands never authorize removal of operator-owned input media.

## Owner decision for engineering evaluation

Prefer a non-shared encrypted workstation. A disposable cloud desktop can satisfy the same checks if the browser runs on that desktop and disk snapshots, identity, cgroups and network access are controlled. Do not expose or forward the console port. Start planning with 8 vCPUs, 32 GiB RAM, 80 GiB free working disk and a separate 24 GiB encrypted snapshot volume with independent backup. These are estimates for one pilot, not measured minimums. Leave the assessment container capped at 4 GiB. Limit concurrency until storage and memory pressure are measured. Allow 128 MiB per selected engine inside the worker scratch budget and account separately for images, Clair and PostgreSQL.

No incremental software subscription is required on existing hardware. For a cloud quote multiply running hours by the regional VM rate and add provisioned disk, backup and egress. For example, at assumed rates of $0.40/hour and $0.10/GiB-month, 40 hours plus 104 GiB is $26.40/month before snapshots, network and tax. Stopped instances can still incur disk charges. No purchase or change of repository visibility is authorized.

1. **Owner and storage administrator.** Create a dedicated encrypted POSIX mount with quotas, private backup, a separate maintenance login and restricted staging. Set ROOT to its empty snapshot directory and TRUST to an empty private policy directory. Run the following as the maintenance identity, only for a new trial. Never overwrite an active trust directory.

```sh
set -eu
umask 077
mkdir -m 700 "$ROOT" "$TRUST"
install -m 400 deploy/evaluation/grype-policy.example.json "$TRUST/policy.json"
findmnt -T "$ROOT"
df -B1 "$ROOT"
python3 -B scripts/grype_store.py "$ROOT" "$TRUST" --capacity
```

The example denies all snapshots. A single maximum slot needs 5,111,838,208 free bytes including 1 GiB reserve. Three database slots plus that archive and reserve need 12,628,030,976 bytes before overhead. Separately budget verification copies, backups and worker scratch. Capacity does not attest encryption, available quota or reader compatibility.

2. **Feed and security reviewers.** The owner may request evaluation-only admission for an exact database, scope local, archive up to 280,000,000 bytes, database up to 3.5 GiB. Require publisher evidence, verified archive and database hashes, schema hash, actual pinned Grype 0.122.1 compatibility receipt and expiry. Two independent signing identities issue the decision. Install the independently approved policy, feed.pem and review.pem read-only. Use the [signed maintenance and rollback procedure](grype-storage-review.md#explicit-storage-approval-for-the-same-snapshot-on-both-readers) only after approval. Compare both pinned policies and verify immutable read-only mounts. No evaluation example or CI key grants activation.

3. **Registry and lab administrators.** Authorize one disposable tenant and a read-only test repository at an immutable platform digest. Use separate discovery and pull credentials with private CA trust. Follow [the exact volume, internal bridge and grant commands](approved-images.md#transfer-an-authorized-package-image). Use separate media and receipt pins for each selected engine. A listed image or an existing volume conveys no approval. Keep secrets outside Git, browser forms, logs and CI. Verify with `./quickstart.sh status` and inspect each feed date under New assessment. The live launcher requires the existing approved audit pin. A stopped worker or unavailable feed cannot provide coverage.

4. **Change owner.** Approve only the verified original, source digests, wheelhouse and isolated recovery contract. Require distinct requester and approver sessions. The approved console recipe signs the recovery decision for the original digest. [The build handoff](image-qualification.md) describes the separate mounts. The normal demo does not issue a job. Require a separately administered assessment of all three manifests and an adjudicator outside development and ownership for [blind scoring](qualification-review.md). The owner may authorize a lab, but cannot independently assess their own work.

5. **Private CI owner.** A self-hosted runner alone cannot satisfy the repository privacy checks. Only in the authorized private repository, enroll a clean ephemeral Linux amd64 runner via Settings → Actions → Runners, label it krino-rootless and protect the krino-rootless environment with a reviewer. Preload verified Go 1.27.5 modules, use rootless Podman and run `GOPROXY=off go mod verify`. Dispatch Worker isolation on main after approval. Require both isolated worker jobs to pass. No long-lived registration token belongs in the repository. The fixed pair and scheduled pin review have separate private event restrictions. Never run unreviewed public pull requests on the protected runner. See [the remaining gate owners and software requirements](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates).

## Design and verification

The reviewer sees the state, exact dependency changes, potential rollback consequences and authorized action first. The client may use the original trust bundle or stored authentication, so this screen states conditions explicitly. Independently observed findings remain separate. Hashes, individual transactions and scanner coverage expand on demand. Configuration rollback remains unknown without a comparable signed baseline. The trial does not affect any production emergency recovery procedure.

Design references include [GOV.UK details](https://design-system.service.gov.uk/components/details/), [warning text](https://design-system.service.gov.uk/components/warning-text/), [W3C reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html) and [visible keyboard focus](https://www.w3.org/WAI/WCAG22/Understanding/focus-visible.html). Check the review with scripts/build_browser.py during the disposable build. scripts/test_evaluation.sh measures cold demo startup, filesystem delta and child resource use on a clean runner. These metrics exclude runner setup, shared services and concurrent system activity. They do not predict capacity.

### Attach an existing private job

Only after the owner has provisioned isolated source, progress, control, public receipts, layouts and decisions per [the build contract](image-qualification.md), use the following names from a fresh private Podman account. Empty volumes do not create trust or a job.

```sh
for part in root control source progress public layouts decisions; do
  podman volume create --label io.krino.local-evaluation=v1 "krino-review-$part"
done
```

The administrator prepares each root as directory 0700 for mapped UID 70. Populate the root volume only with empty mount points named after the six child volumes. Provision each child separately. Keep the console signing key private to control. Share only the required read-only decision view with the worker. Use a signed plan with recovery_review and runtime_inventory enabled. Verify the original and signed workload association before authorizing. Pre-provision the independently approved audit, transfer and encrypted retention volumes as described in [approved images](approved-images.md). Use the following command for the pre-provisioned live review.

```sh
./quickstart.sh live --audit-pin "$APPROVED_PIN" --transfer-pin "$TRANSFER_PIN" --retain-originals --review-build
./quickstart.sh status
```

The processor sees the six read-only mounts including the parent, with only decisions writable among these seven volumes. Only the separately provisioned builder can construct a candidate. No builder key or engine socket enters the console. Validate mounts and UID mappings on site. A current eligible assessment and the signed proposal must match at both decisions. A missing volume stops launch. A missing proposal cannot enable authorization. Never reuse decisions across jobs. Stop the exercise and archive the signed record before retiring provider-managed volumes.
