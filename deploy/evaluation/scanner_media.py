"""Inspect or install an operator-approved offline scanner directory. Linux only."""
import argparse
from contextlib import ExitStack
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

MIB = 1 << 20
PIN = re.compile("[0-9a-f]{64}")
TRIVY = "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"
GRYPE = "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b"
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def check(ok, message="Invalid or incomplete approved media."):
    if not ok:
        raise RuntimeError(message)


def unique(pairs):
    check(len(dict(pairs)) == len(pairs), "Duplicate policy or metadata key.")
    return dict(pairs)


def instant(value):
    check(isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)", value))
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def plan(p, now):
    check(set(p) <= {"images", "tenant", "feeds", "expires", "limits"} and p["tenant"] == "local")
    check(now < instant(p["expires"]) <= now + dt.timedelta(days=1), "Policy expired or exceeds 24 hours.")
    limits = p.get("limits", {})
    bounds = {"archive_mib": 192, "expanded_mib": 384, "layers": 64}
    check(all(k in bounds and type(v) is int and 0 <= v <= bounds[k] for k, v in limits.items()))
    specs = {}
    seen = set()
    check(1 <= len(p["images"]) <= 32)
    for img in p["images"]:
        h = img["digest"]
        check(set(img) <= {"application", "platform", "origin", "digest"} and
              re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._ /-]{0,79}", img["application"]) and
              img["platform"] in ("linux/amd64", "linux/arm64", "linux/arm64/v8") and
              re.fullmatch("sha256:[0-9a-f]{64}", h) and h not in seen)
        seen.add(h)
        if "origin" in img:
            check(all(img["origin"].get(key) for key in ("registry", "authority", "repository")))
        else:
            specs[h[7:]+".tar"] = ((limits.get("archive_mib") or 64)*MIB, None)
    check(p["feeds"], "No scanner feeds approved.")
    for engine, f in p["feeds"].items():
        check(set(f) <= {"issued", "expires", "basis", "sha256", "grype_snapshot", "metadata", "ecosystem"})
        digest, issued, until = f["sha256"], instant(f["issued"]), instant(f["expires"])
        check(PIN.fullmatch(digest) and issued <= now < until <= issued+dt.timedelta(days=1),
              "Invalid feed identity or expired feed.")
        check(f.get("basis", "") in ("", "synthetic", "historical", "evaluation"))
        check(engine == "grype" or "grype_snapshot" not in f)
        if engine == "krino":
            check(f["ecosystem"] in ("PyPI", "npm", "Maven", "Debian", "Alpine", "Ubuntu", "Go"))
            specs[f["ecosystem"]+".zip"] = (64*MIB, digest)
        elif engine == "trivy":
            check(PIN.fullmatch(f["metadata"]))
            specs["trivy-bin"] = (200000000, TRIVY)
            specs["trivy/db/metadata.json"] = (8192, f["metadata"])
            specs["trivy/db/trivy.db"] = (1024*MIB, digest)
        elif engine == "grype":
            size = 2048*MIB
            if "grype_snapshot" in f:
                grant = f["grype_snapshot"]
                size = grant["bytes"]
                check(type(size) is int and 512 <= size <= 4096*MIB and size % 512 == 0 and
                      grant["scope"] == "local" and grant["reader"] == GRYPE and grant["database"] == digest and
                      all(PIN.fullmatch(grant[k]) for k in ("decision", "compatibility", "schema_sha256")) and
                      grant["issued"] == issued.timestamp() and grant["expires"] == until.timestamp(),
                      "Grype snapshot grant does not match.")
            specs["grype-bin"] = (200000000, GRYPE)
            specs["grype/6/vulnerability.db"] = (size, digest)
        elif engine == "clair":
            specs["clair.token"] = (4096, None)
            specs["clair-state.json"] = (65536, digest)
        else:
            raise RuntimeError("Unsupported engine.")
    return specs


def opened(root, name, limit):
    # Walk only fixed allowlisted components. Do not recurse through the
    # operator directory, follow links or reopen files between hash and copy.
    with ExitStack() as stack:
        parent = root
        for component in Path(name).parts[:-1]:
            parent = os.open(component, FLAGS | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, parent)
            secure_dir(parent)
        source = os.fdopen(os.open(Path(name).name, FLAGS, dir_fd=parent), "rb")
    info = os.fstat(source.fileno())
    if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and
            info.st_mode & 0o7077 == 0 and 0 < info.st_size <= limit):
        source.close()
        raise RuntimeError("Check owner, private permissions, file type and byte limits.")
    return source


def secure_dir(fd):
    info = os.fstat(fd)
    check(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
          "Use private staging directories owned by this account with mode 0700.")


class Reader:
    def __init__(self, handle):
        self.handle = handle
        self.digest = hashlib.sha256()

    def read(self, n):
        block = self.handle.read(n)
        self.digest.update(block)
        return block


def stage(root, pin, target, graph=None):
    with ExitStack() as stack:
        fd = os.open(root, FLAGS | os.O_DIRECTORY)
        stack.callback(os.close, fd)
        secure_dir(fd)
        policy = stack.enter_context(opened(fd, "policy.json", 65536))
        data = policy.read(65537)
        check(len(data) <= 65536 and hashlib.sha256(data).hexdigest() == pin, "Policy fingerprint mismatch.")
        p = json.loads(data, object_pairs_hook=unique)
        specs = plan(p, dt.datetime.now(dt.timezone.utc))
        files = {}
        for name, (limit, _) in sorted(specs.items()):
            files[name] = stack.enter_context(opened(fd, name, limit))
        # A truncated import cannot expose an authorized policy before its dependencies.
        files["policy.json"] = policy
        sizes = {n: os.fstat(f.fileno()).st_size for n, f in files.items()}
        if "grype_snapshot" in p["feeds"].get("grype", {}):
            check(sizes["grype/6/vulnerability.db"] == specs["grype/6/vulnerability.db"][0])
        total = sum(sizes.values())
        needed = total + 64*MIB
        if graph:
            check(shutil.disk_usage(graph).free >= needed, "Insufficient Podman storage.")
            if os.stat(graph).st_dev == target.parent.stat().st_dev:
                needed *= 2
        check(shutil.disk_usage(target.parent).free >= needed, "Insufficient private staging space.")
        if "trivy" in p["feeds"]:
            meta = json.loads(files["trivy/db/metadata.json"].read(8193), object_pairs_hook=unique)
            f = p["feeds"]["trivy"]
            check(instant(meta["UpdatedAt"]) == instant(f["issued"]) and instant(meta["NextUpdate"]) >= instant(f["expires"]))
        if "clair" in p["feeds"]:
            state = json.loads(files["clair-state.json"].read(65537), object_pairs_hook=unique)
            check(state["version"] == "4.9.0" and instant(state["issued"]) == instant(p["feeds"]["clair"]["issued"]) and
                  all(i["digest"] in state["manifests"] for i in p["images"]) and files["clair.token"].read(4097).strip())
        specs["policy.json"] = (65536, pin)
        hashes = {}
        with tarfile.open(target, "x:", format=tarfile.USTAR_FORMAT, copybufsize=MIB) as archive:
            directories = {str(d) for n in files for d in Path(n).parents}
            for name in sorted(directories):
                item = tarfile.TarInfo(name)
                item.type, item.mode, item.uid, item.gid = tarfile.DIRTYPE, 0o700, 70, 70
                archive.addfile(item)
            for name, handle in files.items():
                handle.seek(0)
                item = tarfile.TarInfo(name)
                item.uid = item.gid = 70
                item.mode = 0o500 if name.endswith("-bin") else 0o400
                item.size = sizes[name]
                check(0 < item.size <= specs[name][0])
                reader = Reader(handle)
                archive.addfile(item, reader)
                actual = reader.digest.hexdigest()
                check(not handle.read(1) and (not specs[name][1] or actual == specs[name][1]),
                      "Media changed or failed its approved fingerprint.")
                hashes[name] = actual
        plan(p, dt.datetime.now(dt.timezone.utc))
        fingerprint = hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return fingerprint, total, p


def main(argv, prerequisites, owned, pod, name, label):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-dir", type=Path, required=True)
    parser.add_argument("--audit-pin", required=True)
    parser.add_argument("--install", metavar="APPROVED_MEDIA_SHA256")
    args = parser.parse_args(argv)
    os.umask(0o077)
    check(os.getuid() != 0 and PIN.fullmatch(args.audit_pin) and
          (args.install is None or PIN.fullmatch(args.install)), "Use a non-root account and lowercase SHA-256 pins.")
    with ExitStack() as stack:
        graph = None
        if args.install:
            graph = prerequisites()["store"]["graphRoot"]
            lock = os.open(graph, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, lock)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            check(owned("volume", name) is None, "Existing scanner volume. No replacement or merge allowed.")
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        archive = Path(folder)/"media.tar"
        try:
            fingerprint, size, policy = stage(args.from_dir, args.audit_pin, archive, graph)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, tarfile.TarError):
            raise RuntimeError("Check the approved policy and required private files.") from None
        print("Reviewed bytes", size, "· policy expires", policy["expires"])
        for engine, feed in sorted(policy["feeds"].items()):
            print(engine, feed.get("basis") or "unspecified", "· expires", feed["expires"])
        if not args.install:
            print("Inspection only. Review provenance, images and permissions before installing.")
            print("Media SHA-256", fingerprint)
            return
        check(fingerprint == args.install, "Media approval mismatch. Nothing installed.")
        pod("volume", "create", "--label", label, "--label", "io.krino.policy="+args.audit_pin,
            "--label", "io.krino.media="+fingerprint, name)
        try:
            pod("volume", "import", name, str(archive), timeout=900)
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("Import incomplete. Quarantine this volume and inspect it before removal.") from None
        print("Installed private scanner media. Start separately with live and the approved policy pin.")
