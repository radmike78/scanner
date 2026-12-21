"""Single-user evaluation only. No caller-supplied images, secrets or mounts."""
import argparse
import fcntl
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

DB, WEB = "krino-eval-db", "krino-eval-web"
DATA, EXCHANGE = "krino-eval-data", "krino-eval-exchange"
PROCESSOR = "krino-eval-processor"
TRIAL, TRIAL_CHANNEL = "krino-eval-trial", "krino-eval-trial-channel"
PEER, CHANNEL = "krino-eval-peer", "krino-eval-channel"
AUDIT, SOCKET, INPUT = "krino-eval-audit", "krino-eval-audit-channel", "krino-audit-approved"
TRANSFER, RELAY = "krino-eval-transfer", "krino-eval-transfer-channel"
SAMPLE = "krino-eval-sample-registry"
GRANT, INTERNAL = "krino-transfer-approved", "krino-eval-registry-net"
LABEL = "io.krino.local-evaluation"
RESOURCE = LABEL + "=v1"
IMAGES = {PROCESSOR: "localhost/krino-eval-processor:local", DB: "localhost/krino-eval-db:local", WEB: "localhost/krino-eval-web:local"}


def image_kit():
    spec = importlib.util.spec_from_file_location("krino_kit", Path(__file__).with_name("kit.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*args, show=False, check=True, timeout=40):
    return subprocess.run(args, check=check, text=True, timeout=timeout,
                          stdout=None if show else subprocess.PIPE,
                          stderr=None if check else subprocess.DEVNULL)


def pod(*args, **kw):
    return run("podman", *args, **kw).stdout.strip()


def owned(kind, name):
    result = run("podman", kind, "exists", name, check=False)
    if result.returncode == 1:
        return None
    result.check_returncode()
    obj = json.loads(pod(kind, "inspect", name))[0]
    labels = obj.get("Config", {}).get("Labels") or obj.get("Labels") or {}
    if labels.get(LABEL) != "v1":
        raise RuntimeError(f"Refusing to change unrelated {kind} {name}")
    return obj


def review_mounts():
    # Fixed, administrator-created volumes. No caller paths or container API.
    args = []
    for purpose in ("root", "control", "source", "progress", "public", "layouts", "decisions"):
        name = "krino-review-" + purpose
        volume = owned("volume", name)
        if not volume or volume.get("Driver") != "local" or volume.get("Options"):
            raise RuntimeError("Missing or unsupported private review volume: " + name)
        target = "/build-lab" if purpose == "root" else "/build-lab/" + purpose
        flags = "rw" if purpose == "decisions" else "ro"
        args.extend(["-v", name + ":" + target + ":" + flags + ",z,nocopy,nodev,nosuid,noexec"])
    return args


def transfer_network():
    # Accept only a pre-provisioned isolated bridge. Resolve by ID to
    # prevent a name replacement between validation and container launch.
    net = json.loads(pod("network", "inspect", INTERNAL))[0]
    if (net.get("driver") != "bridge" or net.get("internal") is not True
            or (net.get("labels") or {}).get(LABEL) != "v1"
            or not re.fullmatch("[a-f0-9]{64}", net.get("id", ""))):
        raise RuntimeError("Registry transfer requires the labelled internal evaluation bridge.")
    return net["id"]


def prerequisites():
    if sys.platform != "linux" or os.getuid() == 0 or not shutil.which("podman"):
        raise RuntimeError("Use Linux as a regular user with local rootless Podman 4.9+.")
    if os.getenv("CONTAINER_HOST") or os.getenv("CONTAINER_CONNECTION"):
        raise RuntimeError("Use local Podman. Remote connections cannot guarantee loopback exposure.")
    info = json.loads(pod("info", "--format", "json"))
    host = info["host"]
    if tuple(map(int, info["version"]["Version"].split(".")[:2])) < (4, 9):
        raise RuntimeError("Upgrade Podman to 4.9 or later.")
    if not host["security"]["rootless"] or host.get("serviceIsRemote"):
        raise RuntimeError("Local rootless Podman is required.")
    if host["cgroupVersion"] != "v2" or not {"cpu","memory","pids"} <= set(host["cgroupControllers"]):
        raise RuntimeError("Enable delegated cgroup v2 CPU, memory and PID controllers for this user.")
    for field in ("uid_map", "gid_map"):
        ranges = pod("unshare", "cat", "/proc/self/" + field).splitlines()
        if sum(int(line.split()[2]) for line in ranges) < 65536:
            raise RuntimeError("Configure at least 65536 subordinate UIDs and GIDs for this user.")
    return info


def cluster_mount(pin):
    if pin is None:
        return []
    name = "krino-eval-clusters"
    volume = owned("volume", name)
    if (not volume or volume.get("Driver") != "local" or volume.get("Options")
            or (volume.get("Labels") or {}).get("io.krino.reader") != pin):
        raise RuntimeError("Provision a private local cluster relay volume with the approved reader fingerprint.")
    return ["-v", name + ":/clusters:ro,z,nocopy,nodev,nosuid,noexec",
            "-e", "KRINO_CLUSTER_PIN=" + pin]


def candidate_mount(pin, combined=False):
    if pin is None:
        return []
    name = "krino-eval-candidates" + ("-"+pin if combined else "")
    volume = owned("volume", name)
    if (not volume or volume.get("Driver") != "local" or volume.get("Options")
            or (volume.get("Labels") or {}).get("io.krino.build") != pin):
        raise RuntimeError("Provision a private local candidate volume for this build fingerprint.")
    return ["-v", name + ":/opt/krino/candidates:rw,Z,nocopy,nodev,nosuid,noexec",
            "-e", "KRINO_BUILD_PIN=" + pin]


def project_mount(pin, suffix=""):
    if pin is None:
        return []
    name = "krino-eval-project"+suffix
    volume = owned("volume", name)
    if not volume or volume.get("Driver") != "local" or volume.get("Options"):
        raise RuntimeError("Provision the private local krino-eval-project volume first.")
    if (volume.get("Labels") or {}).get("io.krino.project") != pin:
        raise RuntimeError("The project volume does not match the authorized job.")
    return ["-v", name + ":/opt/krino/approved-project:ro,Z,nocopy,nodev,nosuid,noexec",
            "-e", "KRINO_PROJECT_PIN=" + pin]


def trial_image(pin, revision):
    image = owned("image", pin)
    if (not image or image.get("Id", "").removeprefix("sha256:") != pin
            or (image.get("Labels") or {}).get("io.krino.trial") != revision
            or image.get("Config", {}).get("Volumes")
            or image.get("Config", {}).get("Entrypoint") != ["/opt/krino/worker"]):
        raise RuntimeError("Expected a pinned trial worker built for this checkout, with no declared volumes.")
    return pin


def build(info, revision, *, check_only=False):
    pending = []
    for name, image in IMAGES.items():
        current = owned("image", image)
        if not current or current["Labels"].get("io.krino.revision") != revision:
            pending.append(name)
    host = info["host"]
    if host["cpus"] < 2 or host["memTotal"] < 3500 * 1024**2:
        raise RuntimeError("Allocate at least two CPUs and 4 GiB RAM for the Go build.")
    available = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                     if line.startswith("MemAvailable:"))
    if len(os.sched_getaffinity(0)) < 2 or available < (2048 if pending else 768) * 1024:
        raise RuntimeError("Provide two available CPUs and free 2 GiB RAM for builds or 768 MiB for startup.")
    free = shutil.disk_usage(info["store"]["graphRoot"]).free
    if check_only:
        print(f"Rootless Podman · {host['cpus']} CPUs · {host['memTotal']//1024**2} MiB RAM · {free//1024**2} MiB free in image storage")
    if not pending:
        if free < 512 * 1024**2:
            raise RuntimeError("Free 512 MiB in rootless Podman storage.")
        return
    if free < 4 * 1024**3:
        raise RuntimeError("Free 4 GiB in rootless Podman storage before building.")
    if check_only:
        return
    with tempfile.TemporaryDirectory() as tmp:
        # A clean, allowlisted context, excluding local files and Git credentials.
        archive = Path(tmp) / "source.tar"
        run("git", "archive", "-o", archive, revision, "cmd", "internal", "pkg",
            "go.mod", "go.sum", "deploy/evaluation")
        run("tar", "-xf", archive, "-C", tmp)
        archive.unlink()
        for name in pending:
            target = {DB: "database", WEB: "browser", PROCESSOR: "processor", AUDIT: "audit", TRANSFER: "transfer", SAMPLE: "sample-registry"}[name]
            print("Building", target, flush=True)
            run("podman", "build", "--layers", "--target", target, "--label", RESOURCE,
                "--label", "io.krino.revision=" + revision, "-t", IMAGES[name],
                "-f", str(Path(tmp)/"deploy/evaluation/Containerfile"), tmp,
                show=True, timeout=1200)


def ready(port):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        client.request("GET", "/ready", headers={"Host": f"localhost:{port}"})
        return client.getresponse().status == 204
    except (OSError, http.client.HTTPException):
        return False
    finally:
        client.close()


def db_ready():
    return run("podman", "exec", DB, "sh", "-ec",
               "test -f /tmp/initialized && krino-platform ready --config /peer/manager",
               check=False, timeout=10).returncode == 0


def wait(name, test):
    until = time.monotonic() + 90
    while time.monotonic() < until:
        if not owned("container", name)["State"]["Running"]:
            break
        if test():
            return
        time.sleep(0.35)
    raise RuntimeError(name + " failed readiness. Check logs and named volume permissions.")


def stop(containers):
    for name, obj in containers.items():
        if obj:
            pod("stop", "-t", "15", name)
            pod("rm", name)


def launch(name, memory, *args, images=IMAGES):
    pod("run", "-d", "--pull=never", "--name", name, "--label", RESOURCE,
        "--user", "70:70", "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
        "--pids-limit=128", "--memory", memory, "--cpus=2" if name == AUDIT else "--cpus=1",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=" + ("512m" if name == AUDIT else "208m" if name == TRANSFER else "32m") + ",mode=1777",
        *args, images[name])


def access(port):
    if os.getenv("KRINO_MACHINE_QUIET"):
        return
    print(f"Krino is ready at http://localhost:{port}  ·  Sample and local assessments")
    if sys.stdout.isatty():
        print("Local access key (keep private):", pod("exec", WEB, "/krino-eval", "key"))
    else:
        print("In a private terminal, run podman exec krino-eval-web /krino-eval key to see your key.")
    print("Stop with ./quickstart.sh stop  ·  Help with ./quickstart.sh --help")


def main(approved=None):
    if approved is None and sys.argv[1:2] == ["cutover"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import cutover
        return cutover.main(sys.argv[2:], run("git", "rev-parse", "HEAD").stdout.strip(), sys.modules[__name__])
    if approved is None and sys.argv[1:2] == ["model-inventory"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import model_inventory
        return model_inventory.main(sys.argv[2:])
    if sys.argv[1:2] == ["sample"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import sample
        return sample.main(sys.argv[2:], sys.modules[__name__])
    if sys.argv[1:2] == ["maintenance"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import maintenance
        return maintenance.main(sys.argv[2:], run("git", "rev-parse", "HEAD").stdout.strip(),
                                prerequisites, owned, DB, DATA)
    if approved is None and sys.argv[1:2] == ["delivery-request"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import operator_request
        return operator_request.main(sys.argv[2:], run("git", "rev-parse", "HEAD").stdout.strip(),
                                     prerequisites, owned, pod, INPUT, RESOURCE, main)
    if approved is None and sys.argv[1:2] == ["delivery"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import delivery
        return delivery.main(sys.argv[2:], run("git", "rev-parse", "HEAD").stdout.strip(),
                             prerequisites, owned, pod, INPUT, RESOURCE, main)
    if sys.argv[1:2] == ["gradle-lock"]:
        if sys.version_info < (3, 11):
            raise RuntimeError("Use Python 3.11 or newer for Gradle preparation.")
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import gradle_lock
        return gradle_lock.main(sys.argv[2:], prerequisites, pod)
    if sys.argv[1:2] == ["project-media"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import project_media
        return project_media.main(sys.argv[2:], prerequisites, owned, pod, RESOURCE)
    if sys.argv[1:2] == ["scanner-media"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import scanner_media
        return scanner_media.main(sys.argv[2:], prerequisites, owned, pod, INPUT, RESOURCE)
    if sys.argv[1:2] == ["compare"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from compare import launch as lab
        return lab.main(sys.argv[2:], prerequisites, owned, run, pod, stop, wait, RESOURCE)
    if sys.argv[1:2] == ["clair"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import clair_service
        return clair_service.main(sys.argv[2:], prerequisites, owned, run, pod, stop, wait, RESOURCE)
    parser = argparse.ArgumentParser(description="Krino local evaluation", epilog="Use sample --help for the disposable registry. Use model-inventory --help to measure an authorized model directory. Use delivery-request --help, delivery --help, project-media --help or scanner-media --help to inspect or install approved offline media. See maintenance --help for backup and isolated recovery or cutover --help for signed upgrade and fallback.")
    parser.add_argument("action", nargs="?", default="start",
                        choices=["export-images","start","doctor","demo","live","stop","logs","status","reviewer","reset","uninstall"])
    parser.add_argument("--port", type=int, help="localhost port (default 8080 or KRINO_PORT)")
    parser.add_argument("--yes", action="store_true", help="authorize removal of evaluation data")
    parser.add_argument("--cluster-pin", help="trusted runtime collector public key SHA-256, connected live mode only")
    parser.add_argument("--audit-pin", help="enable isolated package checks using an approved policy SHA-256")
    parser.add_argument("--retain-originals", action="store_true", help="encrypt scan inputs in an operator-managed volume")
    parser.add_argument("--transfer-pin", help="enable a separate restricted OCI transfer relay")
    parser.add_argument("--audit-clair", action="store_true", help="join the dedicated offline Clair network namespace")
    parser.add_argument("--review-build", action="store_true", help="attach provisioned isolated review volumes during live evaluation")
    parser.add_argument("--build-pin", help="authorized source and runtime scope for a single held build")
    parser.add_argument("--project-pin", help="operator-approved offline resolution job SHA-256 for the demo worker")
    parser.add_argument("--trial-image", help="exact local SHA-256 of the optional disposable application worker")
    parser.add_argument("--offline-kit", type=Path, help="private directory of prebuilt evaluation images")
    parser.add_argument("--kit-pin", help="independently approved SHA-256 of images.json")
    parser.add_argument("--signer-pin", help="trusted Ed25519 signer DER SHA-256")
    parser.add_argument("--trial-id", help="Include a pinned trial worker in export-images")
    parser.add_argument("--include", choices=("demo","scanner","registry"), help="services to export")
    args = parser.parse_args(approved.argv if approved else None)
    suffix = "-"+approved.manifest if approved else ""
    audit_input = INPUT+suffix
    if args.action == "export-images":
        if not args.offline_kit or args.kit_pin is not None or args.signer_pin is not None:
            parser.error("Provide --offline-kit with a new output directory for export.")
        if args.trial_id is not None and not re.fullmatch("[a-f0-9]{64}", args.trial_id):
            parser.error("Provide the full approved trial image ID.")
    elif args.include or args.trial_id is not None:
        parser.error("--include and --trial-id are for export-images only.")
    elif args.offline_kit or args.kit_pin is not None or args.signer_pin is not None:
        if args.action not in ("demo","live") or not args.offline_kit or not all(
                re.fullmatch("[0-9a-f]{64}", v or "") for v in (args.kit_pin, args.signer_pin)):
            parser.error("Offline start requires demo or live, --offline-kit, --kit-pin and --signer-pin.")
    if args.trial_image is not None and (args.action != "demo" or not re.fullmatch("[a-f0-9]{64}", args.trial_image)):
        parser.error("Supply a full lowercase trial image ID with demo only.")
    if args.project_pin is not None and (not args.trial_image or not re.fullmatch("[a-f0-9]{64}", args.project_pin)):
        parser.error("Supply a full lowercase project digest with --trial-image in demo only.")
    if args.build_pin is not None and (not args.project_pin or not re.fullmatch("[a-f0-9]{64}", args.build_pin)):
        parser.error("Supply a full lowercase build digest with --project-pin in demo only.")
    if args.cluster_pin is not None and (args.action != "live" or args.offline_kit
            or not re.fullmatch("[a-f0-9]{64}", args.cluster_pin)):
        parser.error("Provide a valid cluster relay fingerprint in connected live mode only.")
    if args.review_build and (args.action != "live" or not args.retain_originals):
        parser.error("Private build review requires live evaluation with original evidence retention.")
    requested = args.action
    if requested == "live" and not args.audit_pin:
        parser.error("Live evaluation needs a separately authorized worker policy. No scanner started.")
    if requested == "demo" and args.audit_pin:
        parser.error("Use live with an approved policy.")
    if requested in ("demo", "live"):
        args.action = "start"
    if args.audit_pin is not None and (args.action != "start" or not re.fullmatch("[0-9a-f]{64}", args.audit_pin)):
        parser.error("Supply a SHA-256 pin with start only.")
    if args.transfer_pin is not None and (not args.audit_pin or not re.fullmatch("[0-9a-f]{64}", args.transfer_pin)):
        parser.error("Transfer requires both policy SHA-256 pins.")
    if args.retain_originals and not args.audit_pin:
        parser.error("Retention requires an approved audit policy.")
    if args.audit_clair and not args.audit_pin:
        parser.error("Clair requires an approved audit policy.")
    info = prerequisites()
    lock = os.open(info["store"]["graphRoot"], os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if requested == "export-images":
        targets = dict(IMAGES)
        if args.include in ("scanner", "registry"):
            targets[AUDIT] = "localhost/krino-eval-audit:local"
        if args.include == "registry":
            targets[TRANSFER] = "localhost/krino-eval-transfer:local"
        if args.trial_id:
            targets[TRIAL] = trial_image(args.trial_id, run("git", "rev-parse", "HEAD").stdout.strip())
        image_kit().export(args.offline_kit, targets, run("git", "rev-parse", "HEAD").stdout.strip(), owned, pod)
        return
    if requested == "doctor":
        build(info, run("git", "rev-parse", "HEAD").stdout.strip(), check_only=True)
        print("Local prerequisites passed. Demonstration uses a synthetic sample.")
        for name, label in [(INPUT, "Scanner media"), (GRANT, "Registry permission")]:
            status = "present, approval unverified" if owned("volume", name) else "not provisioned"
            print(label + " · " + status)
        return
    containers = {name: owned("container", name) for name in (WEB, PROCESSOR, DB)}
    running = all(c and c["State"]["Running"] for c in containers.values())
    retention = review_mounts() if args.review_build else []
    retention.extend(cluster_mount(args.cluster_pin))
    if args.retain_originals:
        if not owned("volume", "krino-originals-key") or not owned("volume", "krino-originals"):
            parser.error("Provision both private retention volumes before enabling capture.")
        retention += ["-e", "KRINO_RETAIN=/capture", "-v", "krino-originals-key:/capture/keys:ro,Z",
                     "-v", "krino-originals:/capture/store:Z"]
    trial = owned("container", TRIAL)
    if trial:
        containers[TRIAL] = trial
    worker = owned("container", AUDIT)
    if worker:
        containers[AUDIT] = worker
    transfer = owned("container", TRANSFER)
    if requested == "demo" and (worker or transfer):
        parser.error("A scanner or transfer service exists. Stop that evaluation before starting demo.")
    if transfer:
        containers[TRANSFER] = transfer
    transfer_net = None
    if args.transfer_pin:
        if not owned("volume", GRANT):
            parser.error("Provision the approved transfer policy first.")
        transfer_net = transfer_network()
    if args.transfer_pin or args.action == "uninstall":
        IMAGES[TRANSFER] = "localhost/krino-eval-transfer:local"
    network = "none"
    if args.audit_pin:
        media = owned("volume", audit_input)
        if not media:
            parser.error("Stage the approved offline volume first. See ./quickstart.sh scanner-media --help.")
        if (media.get("Driver") != "local" or media.get("Options") or
                (media.get("Labels") or {}).get("io.krino.policy", args.audit_pin) != args.audit_pin):
            parser.error("Use local private scanner storage matching the approved policy.")
        if args.audit_clair:
            peer = "krino-eval-audit-peer"
            obj = owned("container", peer)
            if not obj or not obj["State"]["Running"] or obj["HostConfig"]["NetworkMode"] != "none":
                parser.error("A dedicated network-isolated Clair namespace is required.")
            network = "container:" + obj["Id"]
    if args.audit_pin or args.action == "uninstall":
        IMAGES[AUDIT] = "localhost/krino-eval-audit:local"
    if args.action == "logs":
        for name, obj in containers.items():
            if obj:
                run("podman", "logs", "--tail", "60", name, show=True)
        return
    actual = None
    if containers[WEB]:
        binding = containers[WEB]["HostConfig"]["PortBindings"]["8080/tcp"][0]
        if binding["HostIp"] != "127.0.0.1":
            raise RuntimeError("Unexpected web binding. Inspect the evaluation containers.")
        actual = int(binding["HostPort"])
    if args.action == "reviewer":
        if not running or not sys.stdout.isatty() or not ready(actual):
            raise RuntimeError("Start Krino and request the evaluation reviewer key in a private terminal.")
        print("Sign in from a separate browser profile. Local review only.")
        print("Reviewer key (keep private):", pod("exec", WEB, "/krino-eval", "reviewer"))
        return
    if args.action == "status":
        if running and db_ready() and ready(actual):
            print(f"Ready at http://localhost:{actual}")
            if trial:
                print("Isolated exercise worker running." if trial["State"]["Running"] else "Exercise worker stopped.")
            if worker:
                if ((owned("volume", INPUT) or {}).get("Labels") or {}).get("io.krino.disposable-registry") == "v1":
                    print("Disposable registry · synthetic applications and one historical advisory.")
                print("Scanner worker running. Check approvals and feed dates in New assessment."
                      if worker["State"]["Running"] else "Scanner worker stopped. Live coverage unavailable.")
            else:
                print("Demo · synthetic sample and local review. No isolated image scanner.")
            return
        print("Stopped or unavailable. Run ./quickstart.sh to start or recover.")
        sys.exit(1)
    if args.action == "stop":
        stop(containers)
        return
    port = args.port if args.port is not None else int(os.getenv("KRINO_PORT", actual or 8080))
    if not 1024 <= port <= 65535:
        parser.error("Use a port from 1024 through 65535.")
    if owned("volume", "krino-eval-cutover"):
        raise RuntimeError("Reserved recovery account. Use cutover resume with the selected signed service kit.")
    volumes = {name: owned("volume", name) for name in (DATA, EXCHANGE, PEER, CHANNEL, SOCKET)}
    if args.transfer_pin or args.action in ("reset", "uninstall"):
        volumes[RELAY] = owned("volume", RELAY)
    if args.action in ("reset","uninstall"):
        if not args.yes:
            parser.error("This deletes the evaluation database. Repeat with --yes to confirm.")
        stop(containers)
        containers = {}
        running = False
        for name, obj in volumes.items():
            if obj:
                pod("volume", "rm", name)
        if args.action == "uninstall":
            for image in IMAGES.values():
                if owned("image", image):
                    pod("rmi", image)
            return
        volumes = dict.fromkeys(volumes)
    revision = run("git", "rev-parse", "HEAD").stdout.strip()
    project = []
    if args.trial_image:
        trial_image(args.trial_image, revision)
        project = project_mount(args.project_pin, suffix) + candidate_mount(args.build_pin, combined=approved is not None)
    if (approved or args.offline_kit) and any(containers.values()):
        parser.error("Stop existing evaluation services before importing offline media.")
    if running and not trial and not args.trial_image and not transfer and not args.audit_pin and all(c["Config"]["Labels"].get("io.krino.revision")==revision for c in containers.values()):
        if actual == port and db_ready() and ready(port):
            access(port)
            return
    if port != actual or not (containers.get(WEB) or {}).get("State",{}).get("Running"):
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError as exc:
                raise RuntimeError(f"Cannot bind port {port}. Try ./quickstart.sh --port 8181") from exc
    if approved:
        build(info, revision, check_only=True)
        IMAGES.update(approved.validate(owned, IMAGES, revision, INPUT))
    elif args.offline_kit:
        build(info, revision, check_only=True)
        identifiers = image_kit().restore(args.offline_kit, IMAGES, revision, args.kit_pin, args.signer_pin, owned, pod)
        IMAGES.update(identifiers)
    else:
        build(info, revision)
    stop(containers)
    for name, obj in volumes.items():
        if not obj:
            pod("volume", "create", "--label", RESOURCE, name)
    run_stack(args, port, revision, DATA, IMAGES, audit_input, retention, network, transfer_net, project)
    if approved:
        try:
            approved.record_ready(pod, RESOURCE)
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("Services started but activation history failed. Run ./quickstart.sh stop.") from None
    access(port)


def run_stack(args, port, revision, data, images, audit_input, retention, network, transfer_net, project, probe=None):
    launch(DB, "512m", "--network=none", "-v", data+":/var/lib/postgresql/data:U",
           "-v", EXCHANGE+":/exchange:z,U", "-v", PEER+":/peer:z,U", images=images)
    wait(DB, db_ready)
    link = []
    if args.transfer_pin:
        launch(TRANSFER, "512m", "--network=" + transfer_net, "-e", "KRINO_TRANSFER_PIN=" + args.transfer_pin,
               "-e", "GOMAXPROCS=1", "-e", "GOMEMLIMIT=320MiB",
               "-v", RELAY+":/relay:z,U", "-v", GRANT+":/grant:ro,z", images=images)
        link = ["-v", RELAY+":/relay:ro,z"]
    if args.audit_pin:
        launch(AUDIT, "4g", "--network=" + network, "-e", "KRINO_AUDIT_PIN=" + args.audit_pin,
               "-e", "GOMAXPROCS=2", "-e", "GOMEMLIMIT=1GiB",
               "-v", SOCKET+":/audit:z,U", "-v", audit_input+":/approved:ro,z", *link, images=images)
        if probe:
            probe()
    if args.trial_image:
        # The worker has no manager, database, scanner, registry or Podman socket.
        pod("run", "-d", "--pull=never", "--name", TRIAL, "--label", RESOURCE,
            "--user", "70:70", "--network=none", "--read-only", "--cap-drop=all",
            "--security-opt=no-new-privileges", "--pids-limit=192", "--cpus=2", "--memory=1536m",
            "--tmpfs", "/tmp:rw,nodev,nosuid,noexec,size=384m,mode=1777",
            "-v", TRIAL_CHANNEL + ":/trials:rw,z,U,nocopy,nodev,nosuid,noexec",
            "-e", "KRINO_TRIAL_IMAGE=" + args.trial_image, "-e", "KRINO_TRIAL_REVISION=" + revision,
            *project, args.trial_image)
        retention.extend(["-v", TRIAL_CHANNEL + ":/trials:ro,z,nocopy,nodev,nosuid,noexec"])
    launch(PROCESSOR, "512m", "--network=none", "-v", SOCKET+":/audit:ro,z", "-e", "GOMEMLIMIT=384MiB",
           "-v", PEER+":/peer:ro,z", "-v", CHANNEL+":/channel:z,U", *retention, images=images)
    launch(WEB, "128m", "--tmpfs", "/run/evaluation:rw,nosuid,nodev,noexec,size=1m,mode=1777", "-v", CHANNEL+":/channel:ro,z", "-v", EXCHANGE+":/exchange:ro,z", "-e", f"LOCAL_PORT={port}",
           "-p", f"127.0.0.1:{port}:8080", images=images)
    def stack_ready():
        if args.trial_image and not owned("container", TRIAL)["State"]["Running"]:
            raise RuntimeError("Trial worker stopped. Inspect the approved worker and runtime.")
        if args.audit_pin and not owned("container", AUDIT)["State"]["Running"]:
            raise RuntimeError("Scanner stopped. No live coverage. Check worker policy and approved media.")
        if args.transfer_pin and not owned("container", TRANSFER)["State"]["Running"]:
            raise RuntimeError("Transfer relay stopped. Check the grant, pin and private volume permissions.")
        if not owned("container", PROCESSOR)["State"]["Running"]:
            raise RuntimeError("Processor stopped. Check ./quickstart.sh logs and database permissions.")
        return ready(port)

    wait(WEB, stack_ready)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        print("Krino:", error, file=sys.stderr)
        print("Check podman info, storage and network access. Try ./quickstart.sh logs.", file=sys.stderr)
        sys.exit(1)
