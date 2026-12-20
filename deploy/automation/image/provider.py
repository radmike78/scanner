"""Rootless single-tenant provider. No socket, remote service or caller-supplied instructions."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import threading
from collections import Counter

CANCEL = threading.Event()
TRIAL = threading.local()
HERE = Path(__file__).resolve().parent
TOOLS = "/usr/bin:/bin"
SYFT = "17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5"
BASES = {
    "debian": ("debian", "ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d"),
    "ubuntu": ("ubuntu", "b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486"),
    "ubuntu-new": ("ubuntu", "2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a"),
    "alpine": ("python", "a61cbd76a882645de7f91423329fe43a67eed60d7da24f9e5331414bb3618b20"),
}
WHEELS = {
    "2024.6.2": "ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56",
    "2026.11.20": "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
}
DEB = "35deae8ce611c865bc9fc88120d9e4eaa93e001324a1db8403adfec280ce693b"
DIGEST = re.compile(r"[a-f0-9]{64}")
LABEL = re.compile(r"[a-z][a-z0-9.-]{0,61}")
CONFIG = ("Entrypoint", "Cmd", "Env", "User", "Labels", "WorkingDir", "Healthcheck",
          "ExposedPorts", "Volumes", "StopSignal", "Shell")


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hashed(path, limit=512 << 20):
    require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit, "invalid input")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encode(data):
    return json.dumps(data, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate field")
    return dict(pairs)


def read(path, limit=65536):
    hashed(path, limit)
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def private(path):
    info = path.lstat()
    require(not path.is_symlink() and info.st_uid == os.geteuid() and not info.st_mode & 0o077, "private path required")


def run(*args, timeout=120, diagnostic=False):
    require(not CANCEL.is_set() and not (getattr(TRIAL,"stop",None) and TRIAL.stop.exists()), "job cancelled")
    env = {k: os.environ[k] for k in ("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") if k in os.environ}
    env.update(PATH=TOOLS, LANG="C.UTF-8", SYFT_CHECK_FOR_APP_UPDATE="false",
               SYFT_PARALLELISM="2", GOMAXPROCS="2")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                              env=env, start_new_session=True) as child:
            end = time.monotonic() + timeout
            try:
                while child.poll() is None:
                    require(not CANCEL.is_set() and not (getattr(TRIAL,"stop",None) and TRIAL.stop.exists()), "job cancelled")
                    require(time.monotonic() < end and out.tell() + err.tell() < 2 << 20, "job limit")
                    time.sleep(.05)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
            require(out.tell() + err.tell() < 2 << 20, "output limit")
            if child.returncode and diagnostic:
                err.seek(0)
                # Only fixed test images, no arbitrary registry or caller logs.
                print(err.read(1500).decode(errors="replace"), flush=True)
            require(child.returncode == 0, "failed " + Path(args[0]).name + " " + str(args[1]))
            out.seek(0)
            return out.read()


def pod(*args):
    return run("podman", "--remote=false", *args, diagnostic=True)


def reference(key):
    name, pin = BASES[key]
    return "docker.io/library/" + name + "@sha256:" + pin


def wheel(version):
    return "certifi-" + version + "-py3-none-any.whl"


def contract(family, probe, regression=False, coordinated=None):
    inputs = {"probe": probe}
    if coordinated is not None:
        import pythonlock
        require(family == "alpine" and not regression, "invalid Python workflow")
        inputs.update(pythonlock.bindings(coordinated))
        action = pythonlock.ACTION
        delta = {"python:"+k: v for k,v in pythonlock.VERSIONS.items()}
    elif family == "debian":
        inputs["candidate.deb"] = DEB
        delta = {"deb:passwd": ["1:4.17.4-2", "1:4.17.5-0+deb13u1"]}
        action = "vendor security update"
    elif family == "alpine":
        inputs.update({wheel(k): v for k, v in WHEELS.items()})
        delta = {"python:certifi": list(WHEELS)}
        action = "application dependency update"
    else:
        require(family == "ubuntu", "unsupported distribution")
        delta = read(HERE / "ubuntu-delta.json")
        action = "base image replacement"
    targets = {"python:certifi": "CVE-2024-39689", "python:requests": "CVE-2024-47081"}
    return {**({"targets": targets} if coordinated is not None else {}),
            "family": family, "base": reference(family),
            "replacement": reference("ubuntu-new" if family == "ubuntu" else family),
            "platform": "linux/amd64", "action": action, "release": "1.0", "inputs": inputs,
            "delta": delta, "profile": "cpu-classifier/v1", "negative": regression,
            "recipe": hashed(Path(__file__)) if coordinated is None else
            sha((hashed(Path(__file__))+hashed(HERE/"pythonlock.py")).encode())}


def authorize(root, pin, tenant, now):
    private(root)
    for name in ("plan.json", "plan.sig", "authority.pem"):
        private(root / name)
        hashed(root / name, 16384)
    with tempfile.TemporaryDirectory() as directory:
        # Decode the same private snapshot that OpenSSL actually verifies.
        tmp = Path(directory)
        for name in ("plan.json", "plan.sig", "authority.pem"):
            shutil.copyfile(root/name, tmp/name)
        require(hashed(tmp / "authority.pem") == pin, "wrong approval authority")
        run("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", tmp / "authority.pem",
            "-sigfile", tmp / "plan.sig", "-in", tmp / "plan.json")
        plan = read(tmp / "plan.json")
        require(sha(encode(plan)) == hashed(tmp/"plan.json"), "noncanonical plan")
    extra = set()
    if "runtime_inventory" in plan:
        require(plan["runtime_inventory"] is True and
                sum("python-plan.json" in j["inputs"] for j in plan["jobs"])==1, "invalid inventory request")
        extra.add("runtime_inventory")
    if "recovery_review" in plan:
        require(plan["recovery_review"] is True and plan.get("runtime_inventory") is True
                and "console" in plan, "invalid recovery review")
        extra.add("recovery_review")
    if "console" in plan:
        require(DIGEST.fullmatch(plan["console"]) and plan["console"] != pin
                and sum("python-plan.json" in j["inputs"] for j in plan["jobs"]) == 1, "invalid gate")
        extra.add("console")
    if tenant=="local":
        require("console" in plan and len(plan["jobs"])==1 and re.fullmatch("[a-f0-9-]{36}",plan["link"])
                and DIGEST.fullmatch(plan["workload"]) and re.fullmatch("sha256:[0-9a-f]{64}",plan["original"]),
                "invalid linked review")
        extra.update(("link","workload","original"))
    require(set(plan) == extra | {"archive", "schema", "tenant", "owner", "nonce", "issued", "expires", "jobs", "workers", "thresholds"}
            and plan["schema"] == "krino.image-lab/v1" and plan["tenant"] == tenant
            and LABEL.fullmatch(tenant) and LABEL.fullmatch(plan["owner"]) and DIGEST.fullmatch(plan["nonce"])
            and type(plan["issued"]) is int and type(plan["expires"]) is int
            and plan["issued"] <= now < plan["expires"] <= plan["issued"] + 3600
            and type(plan["workers"]) is int and 1 <= plan["workers"] <= 2
            and 1 <= len(plan["jobs"]) <= 6, "invalid or expired permit")
    limits = plan["thresholds"]
    require(set(limits) == {"ready_us", "latency_us", "min_requests_s", "wall_ms"}
            and all(type(v) is int and 0 < v <= 10000000 for v in limits.values()), "invalid profile")
    from archive import verified
    require(verified(root) == plan["archive"], "changed repository evidence")
    seen = set()
    for job in plan["jobs"]:
        require(DIGEST.fullmatch(job["inputs"]["probe"]), "invalid application identity")
        require(type(job["negative"]) is bool and job == contract(job["family"], job["inputs"]["probe"], job["negative"], job["inputs"].get("python-plan.json"))
                and sha(encode(job)) not in seen, "invalid or duplicate build")
        seen.add(sha(encode(job)))
        for name, expected in job["inputs"].items():
            require(hashed(root / name, 32 << 20) == expected, "input substitution")
    return plan


def blob(layout, descriptor):
    algo, pin = descriptor["digest"].split(":")
    require(algo == "sha256" and DIGEST.fullmatch(pin), "bad OCI digest")
    path = layout / "blobs" / algo / pin
    require(hashed(path) == pin and path.stat().st_size == descriptor["size"], "substituted OCI object")
    return path


def inspect(layout, image):
    index = read(layout / "index.json")
    descriptor, = index["manifests"]
    path = blob(layout, descriptor)
    manifest = read(path)
    require(manifest["schemaVersion"] == 2 and 1 <= len(manifest["layers"]) <= 64, "unsupported manifest")
    config = read(blob(layout, manifest["config"]), 2 << 20)
    require(config["os"] == "linux" and config["architecture"] == "amd64"
            and manifest["config"]["digest"].removeprefix("sha256:") == image, "platform or image mismatch")
    size = sum(blob(layout, layer).stat().st_size for layer in manifest["layers"])
    require(0 < size <= 512 << 20, "oversize image")
    settings = config["config"]
    require(settings["User"] == "65532:65532" and settings["Entrypoint"] == ["/opt/krino/probe"]
            and not settings.get("Volumes"), "unsafe workload")
    return path, {k: sha(encode(settings.get(k))) for k in CONFIG}, size


def inventory(sbom):
    require(sbom["descriptor"]["version"] == "1.57.2" and sbom["schema"]["version"] == "16.1.13"
            and 0 < len(sbom["artifacts"]) <= 10000, "invalid SBOM")
    rows = Counter()
    for a in sbom["artifacts"]:
        require(a["name"] and a["type"] and a["version"], "incomplete package")
        # Syft records image layer coordinates on each license observation.
        # Compare declarations, retaining the exact locations in the original SBOM.
        licenses = sorted(encode({k: v for k, v in lic.items() if k != "locations"})
                          for lic in a.get("licenses") or [])
        rows[(a["type"] + ":" + a["name"], a["version"], sha(b"\n".join(licenses)))] += 1
    return rows


def compare(a, b, expected):
    removed, added = list((a-b).elements()), list((b-a).elements())
    changes = {}
    for name, old, license_id in removed:
        matches = [row for row in added if row[0] == name]
        require(len(matches) == 1 and name not in changes, "unexpected removal or ambiguous package")
        new = matches[0]
        require(new[2] == license_id, "license change requires review: " + name)
        changes[name] = [old, new[1]]
    require(len(added) == len(removed) and changes == expected and changes, "unapproved dependency delta")
    return changes


def probe(image, limits):
    start = time.monotonic()
    raw = pod("run", "--rm", "--pull=never", "--network=none", "--read-only",
              "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=48",
              "--memory=192m", "--cpus=1", "--user=65532:65532", "--timeout=20",
              "--tmpfs=/tmp:rw,size=8m,noexec,nosuid,nodev", image)
    row = json.loads(raw, object_pairs_hook=unique)
    row["wall_ms"] = round((time.monotonic()-start)*1000, 2)
    row["passed"] = (row["prediction"] == "high" and row["transactions"] == 20
                     and row["release"] == "1.0" and row["authorization"] == "401/403"
                     and row["uid"] == 65532 and row["storage"] == "ephemeral"
                     and 0 <= row["latency_us"] <= limits["latency_us"] and 0 < row["ready_us"] <= limits["ready_us"]
                     and row["requests_s"] >= limits["min_requests_s"] and row["wall_ms"] <= limits["wall_ms"])
    return row


def build(job, source, output, syft, updated):
    ref = job["replacement" if updated else "base"]
    meta, = json.loads(pod("image", "inspect", ref))
    require(meta["Os"] == "linux" and meta["Architecture"] == "amd64"
            and ref in meta["RepoDigests"], "unapproved local base")
    base_id = meta["Id"].removeprefix("sha256:")
    require(DIGEST.fullmatch(base_id), "invalid local base")
    recipe = ["FROM " + base_id]
    output.mkdir(mode=0o700)
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as name:
        ctx = Path(name)
        for item, expected in job["inputs"].items():
            if item == "candidate.deb" and not updated:
                continue
            shutil.copyfile(source / item, ctx / item)
            require(hashed(ctx / item) == expected, "substituted staged input")
            (ctx / item).chmod(0o555 if item == "probe" else 0o444)
        if job["family"] == "debian" and updated:
            recipe.extend(["COPY candidate.deb /tmp/update.deb",
                           "RUN test \"$(dpkg-query -W -f='${Version}' passwd)\" = '1:4.17.4-2' && "
                           "DEBIAN_FRONTEND=noninteractive dpkg -i /tmp/update.deb && apt-get check && rm /tmp/update.deb"])
        extra = {}
        if "python-plan.json" in job["inputs"]:
            import pythonlock
            extra["lock_sha256"] = pythonlock.resolve(ctx, output, base_id, updated)
            recipe.extend(["COPY *.whl requirements.lock /approved/",
                           "RUN python3 -IB -m pip --isolated --disable-pip-version-check install --no-cache-dir "
                           "--no-index --only-binary=:all: --find-links=/approved --require-hashes -r /approved/requirements.lock "
                           "&& python3 -IB -m pip --isolated check && rm -r /approved"])
        elif job["family"] == "alpine":
            version = list(WHEELS)[int(updated)]
            recipe.extend(["COPY " + wheel(version) + " /tmp/",
                           "RUN python3 -m pip install --disable-pip-version-check --no-index --no-cache-dir --no-deps /tmp/"
                           + wheel(version) + " && python3 -m pip check && rm /tmp/" + wheel(version)])
        (ctx / "profile").write_text("broken" if updated and job["negative"] else "v1")
        (ctx / "profile").chmod(0o444)
        recipe.extend(["COPY probe profile /opt/krino/", "USER 65532:65532", "WORKDIR /opt/krino",
                       'ENTRYPOINT ["/opt/krino/probe"]'])
        (ctx / "Containerfile").write_text("\n".join(recipe)+"\n")
        shutil.copyfile(ctx / "Containerfile", output / "Containerfile")
        log = pod("build", "--network=none", "--pull=never", "--no-cache", "--layers=false",
                  "--timestamp=1797379200", "--memory=768m", "--cpu-period=100000", "--cpu-quota=100000",
                  "--format=oci", "--iidfile", output / "id", ctx)
        (output / "build.log").write_bytes(log)
    image = (output / "id").read_text().strip().removeprefix("sha256:")
    require(DIGEST.fullmatch(image), "invalid constructed identity")
    elapsed = round(time.monotonic() - start, 3)
    start = time.monotonic()
    layout = output / "image"
    pod("save", "--format=oci-dir", "--output", layout, image)
    manifest, settings, size = inspect(layout, image)
    shutil.copyfile(manifest, output / "manifest.json")
    extraction = round(time.monotonic()-start, 3)
    start = time.monotonic()
    flags = []
    for fmt in ("syft-json", "spdx-json", "cyclonedx-json"):
        flags.extend(["-o", fmt+"="+str(output / fmt)])
    run(syft, "scan", "oci-dir:"+str(layout), "-q", *flags, diagnostic=True)
    sboms = {k: hashed(output / k, 32 << 20) for k in ("syft-json", "spdx-json", "cyclonedx-json")}
    rows = inventory(read(output / "syft-json", 32 << 20))
    return {**extra, "manifest": "sha256:"+hashed(manifest), "image_id": image, "config": settings,
            "bytes": size, "base": ref, "sboms": sboms, "package_count": sum(rows.values()),
            "recipe_sha256": hashed(output / "Containerfile"), "log_sha256": hashed(output / "build.log"),
            "build_s": elapsed, "export_s": extraction, "sbom_s": round(time.monotonic()-start, 3)}, rows
