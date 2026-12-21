"""Stage approved local project inputs for the offline evaluation worker."""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from scanner_media import MIB, PIN, FLAGS, Reader, check, instant, opened, secure_dir, unique

PROJECT = "krino-eval-project"
OUTPUT = "krino-eval-candidates"


def document(root, name, pin, limit):
    with opened(root, name, limit) as handle:
        raw = handle.read(limit+1)
    check(len(raw) <= limit and hashlib.sha256(raw).hexdigest() == pin, "Document fingerprint mismatch.")
    return raw, json.loads(raw, object_pairs_hook=unique)


def materials(job):
    review = job["review"]
    check(PIN.fullmatch(review["research"]) and not review.get("holds") and
          not any(m.get("conflicts") for m in review.get("matches", [])) and
          1 <= len(review["targets"]) <= 32, "Review is missing, conflicted or on hold.")
    check(1 <= len(job["files"]) <= 32 and set(job["files"]) == set(review["inputs"]))
    for name, encoded in job["files"].items():
        check(hashlib.sha256(base64.b64decode(encoded, validate=True)).hexdigest() == review["inputs"][name],
              "An original manifest differs from the review.")
    common = {"review", "files"}
    tool = review["tool"]
    files = {}
    if tool == "pip":
        check(review["kind"] == "pypi" and set(job) == common | {"pins"} and 1 <= len(job["pins"]) <= 128)
        for name, pin in job["pins"].items():
            check(re.fullmatch(r"[a-z0-9_]{1,96}-[0-9.]{1,30}-py3-none-any\.whl", name))
            files["wheels/"+name] = (16*MIB, pin)
    elif tool in ("Maven", "Gradle"):
        if tool == "Gradle":
            common.add("candidate_lock")
            check(0 < len(base64.b64decode(job["candidate_lock"], validate=True)) <= 96 << 10)
        check(review["kind"] == "maven" and set(job) == common | {"approved"} and 1 <= len(job["approved"]) <= 512)
        for coordinate, pair in job["approved"].items():
            group, name, version = coordinate.split(":")
            check(1 <= len(group.split(".")) <= 24 and len(coordinate) <= 240 and
                  all(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_-]*", s) for s in [*group.split("."), name]) and
                  re.fullmatch(r"[0-9]{1,8}(\.[0-9]{1,8}){2}", version) and len(pair) == 2)
            stem = f"repository/{group.replace('.', '/')}/{name}/{version}/{name}-{version}"
            files[stem+".pom"] = (128*1024, pair[0])
            files[stem+".jar"] = (4*MIB, pair[1])
    else:
        check(tool in ("npm", "pnpm", "yarn") and review["kind"] == "npm" and
              {"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock"}[tool] in job["files"] and set(job) == common | {"original", "candidate"})
        total = 0
        for graph in ("original", "candidate"):
            check(1 <= len(job[graph]) <= 256)
            for encoded in job[graph]:
                block = base64.b64decode(encoded, validate=True)
                total += len(block)
                check(block[:2] == b"\x1f\x8b" and len(block) <= 4*MIB and total <= 22*MIB)
    return files


def stage(root, job_pin, build_pin, target):
    secure_dir(root)
    raw, job = document(root, "job.json", job_pin, 32*MIB)
    files = materials(job)
    review = job["review"]
    expires = instant(review["expires"])
    check(expires > dt.datetime.now(dt.timezone.utc), "Project approval expired.")
    check(review["tool"] not in ("Maven", "Gradle") or len(raw) <= 4*MIB)
    if build_pin:
        scope, build = document(root, "build.json", build_pin, 4096)
        check(build["schema"] == "krino.build/v1" and build["job_sha256"] == job_pin and
              PIN.fullmatch(build["nonce"]) and re.fullmatch("sha256:[a-f0-9]{64}", build["base_manifest"]) and
              re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,179}", build["entry"]) and
              ".." not in build["entry"].split("/") and instant(build["expires"]) <= expires)
        if "original_manifest" in build:
            check(re.fullmatch("sha256:[a-f0-9]{64}", build["original_manifest"]) and
                  build["original_manifest"] != build["base_manifest"], "Invalid original application manifest digest.")
        expires = instant(build["expires"])
        files["runtime.tar"] = (64*MIB, build["runtime_sha256"])
        files["source.tar"] = (5*MIB, build["source_sha256"])
    used = 0
    with tarfile.open(target, "x:", format=tarfile.PAX_FORMAT, copybufsize=MIB) as archive:
        def save(name, mode, stream=None, size=0):
            info = tarfile.TarInfo(name)
            info.uid = info.gid = 70
            info.mode, info.size = mode, size
            if stream is None:
                info.type = tarfile.DIRTYPE
            archive.addfile(info, stream)

        for d in sorted({str(p) for n in files for p in Path(n).parents if str(p) != "."}):
            save(d, 0o500)
        for name, (limit, pin) in sorted(files.items()):
            check(PIN.fullmatch(pin))
            with opened(root, name, limit) as handle:
                size = os.fstat(handle.fileno()).st_size
                check(0 < size <= limit)
                if name.startswith(("wheels/", "repository/")):
                    used += size
                    check(used <= (128 if review["tool"] == "pip" else 48)*MIB)
                reader = Reader(handle)
                save(name, 0o400, reader, size)
                check(not handle.read(1) and reader.digest.hexdigest() == pin, "Project material fingerprint mismatch.")
        if build_pin:
            save("build.json", 0o400, io.BytesIO(scope), len(scope))
        save("job.json", 0o400, io.BytesIO(raw), len(raw))
    check(expires > dt.datetime.now(dt.timezone.utc), "Authorization expired.")
    return review["tool"], expires


def guard_output(owned, pin, output):
    if not pin:
        return
    # A new generation may supply new source, never a second empty
    # destination for a previously authorized build.
    versioned = OUTPUT+"-"+pin
    check(output in (OUTPUT, versioned))
    alternate = owned("volume", OUTPUT if output == versioned else versioned)
    if alternate is not None:
        other = (alternate.get("Labels") or {}).get("io.krino.build", "")
        check(output == versioned and PIN.fullmatch(other) and other != pin,
              "Build already has a reserved candidate directory. Preserve prior decisions.")


def provision(pod, owned, label, archive, job_pin, build_pin, *, project=PROJECT, output=OUTPUT):
    guard_output(owned, build_pin, output)
    names = [project, output] if build_pin else [project]
    check(all(owned("volume", n) is None for n in names),
          "Existing project or candidate volume. Refusing to overwrite reviewed material.")
    for name in reversed(names):
        key = "io.krino.project="+job_pin if name == project else "io.krino.build="+build_pin
        pod("volume", "create", "--label", label, "--label", key, name)
        volume = owned("volume", name)
        check(volume and volume["Driver"] == "local" and not volume.get("Options") and
              volume["Labels"][key.split("=")[0]] == key.split("=")[1])
        if name == project:
            pod("volume", "import", name, str(archive), timeout=180)
        path = Path(volume["Mountpoint"])
        check(path.is_absolute() and path.name == "_data" and path.parent.name == name)
        pod("unshare", "chown", "70:70", "--", str(path))
        pod("unshare", "chmod", "0500" if name == project else "0700", "--", str(path))


def main(argv, prerequisites, owned, pod, label):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-dir", type=Path, required=True)
    parser.add_argument("--project-pin", required=True)
    parser.add_argument("--build-pin")
    parser.add_argument("--install", action="store_true", help="Create fresh worker volumes, without starting a worker")
    args = parser.parse_args(argv)
    check(os.getuid() != 0 and PIN.fullmatch(args.project_pin) and
          (args.build_pin is None or PIN.fullmatch(args.build_pin)), "Expected approved SHA-256 fingerprints.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory)/"input.tar"
        check(shutil.disk_usage(directory).free >= 256*MIB, "Reserve 256 MiB private scratch.")
        fd = os.open(args.from_dir, FLAGS | os.O_DIRECTORY)
        try:
            try:
                tool, expires = stage(fd, args.project_pin, args.build_pin, target)
            except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError, OverflowError, tarfile.TarError):
                raise RuntimeError("Check the approved job, build scope, private paths, files and budgets.") from None
        finally:
            os.close(fd)
        print(tool, "·", "build inputs" if args.build_pin else "resolution inputs", "· expires", expires.isoformat())
        if not args.install:
            print("Inspection only. The worker will repeat authorization and validate dependency resolution.")
            return
        graph = prerequisites()["store"]["graphRoot"]
        lock = os.open(graph, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            check(shutil.disk_usage(graph).free >= target.stat().st_size + 256*MIB, "Insufficient volume storage.")
            check(owned("container", "krino-eval-trial") is None, "Stop the old trial before installing inputs.")
            check(dt.datetime.now(dt.timezone.utc) < expires, "Authorization expired.")
            provision(pod, owned, label, target, args.project_pin, args.build_pin)
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("Provisioning interrupted. Inspect any reserved volumes. Do not launch the trial.") from None
        finally:
            os.close(lock)
    print("Private inputs staged. Start the approved trial worker separately. No build authorized by installation.")
