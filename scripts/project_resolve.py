"""Read one operator-pinned project and return only the regenerated lock and fingerprints."""
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import node_resolve
from node_isolation import private_worker
from node_resolve import require, sha, unique
import pep621
sys.path.pop(0)


MAX_JOB = 32 << 20
MAX_LOCK = 96 << 10
PIN = re.compile("[a-f0-9]{64}")
VERSION = re.compile(r"[0-9]{1,8}(?:[.][0-9]{1,8}){1,3}")
WORKSPACE = re.compile(r"(?:packages|apps)/[a-z0-9][a-z0-9_-]{0,62}")
LICENSE = re.compile(r"MIT|ISC|BSD-[23]-Clause|Apache-2[.]0|MPL-2[.]0|0BSD|Unlicense|CC0-1[.]0|UNLICENSED")


@contextmanager
def sealed(name, parent=None, directory=False):
    """Open a fixed or validated leaf, never follow a link or wait on a FIFO."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=parent)
    try:
        info = os.fstat(fd)
        require(info.st_uid in {0, os.geteuid()} and not info.st_mode & 0o222)
        require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        yield fd
    finally:
        os.close(fd)


def read_job(pin):
    require(PIN.fullmatch(pin))
    with sealed("approved-project", directory=True) as folder, sealed("job.json", folder) as fd:
        size = os.fstat(fd).st_size
        require(0 < size <= MAX_JOB)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(size + 1)
        require(len(raw) == size and sha(raw) == pin)
        return raw


def check_wheels(pins):
    require(isinstance(pins, dict) and 0 < len(pins) <= 128)
    with sealed("approved-project", directory=True) as folder, sealed("wheels", folder, True) as wheels:
        for key in pins:
            require(re.fullmatch(r"[a-z0-9_]{1,96}-[0-9.]{1,30}-py3-none-any[.]whl", key))
            with sealed(key, wheels) as fd:
                require(0 < os.fstat(fd).st_size <= 16 << 20)


def python_lock(job):
    require(set(job) == {"review", "files", "pins"})
    manifest, lock_name = pep621.locked_names(job["review"])
    require(manifest and set(job["files"]) in ({manifest, lock_name},
                                              {manifest, lock_name, "constraints.txt"}))
    require(all(len(v) <= 176 << 10 for v in job["files"].values()))
    files = {name: base64.b64decode(data, validate=True) for name, data in job["files"].items()}
    check_wheels(job["pins"])
    payload = pep621.prepare(files[manifest], job["review"], files[lock_name],
                             job["pins"], files.get("constraints.txt"))
    # Only the outer, pre-authorized digest confers permission. The inner digest
    # guards deterministic conversion into the existing wheel resolver format.
    solved = pep621.resolve(payload, sha(payload), Path("approved-project/wheels"))
    lock = solved["candidate_lock"].encode("ascii")
    require(lock.endswith(b"\n") and all(re.fullmatch(
        rb"[a-z0-9-]{1,96}==[0-9.]{1,30} --hash=sha256:[0-9a-f]{64}", row)
        for row in lock[:-1].split(b"\n")))
    hashes = {manifest: solved["candidate_sha256"], lock_name: solved["candidate_lock_sha256"]}
    if "constraints.txt" in files:
        hashes["constraints.txt"] = solved["candidate_constraints_sha256"]
    return "pip", solved["pip"], lock, hashes


def public_npm_lock(data):
    """Disallow arbitrary metadata, paths, registry addresses and credential-bearing URLs."""
    doc = node_resolve.decode(data)
    require(set(doc) == {"name", "version", "lockfileVersion", "requires", "packages"})
    require(doc["lockfileVersion"] == 3 and doc["requires"] is True and "" in doc["packages"])
    node_resolve.package(doc["name"])
    require(VERSION.fullmatch(doc["version"]))
    for path, entry in doc["packages"].items():
        name = path.removeprefix("node_modules/")
        external = path.startswith("node_modules/")
        if external:
            node_resolve.package(name)
            if "link" in entry:
                require(set(entry) == {"link", "resolved"} and entry["link"] is True
                        and WORKSPACE.fullmatch(entry["resolved"]))
                continue
            require(entry["resolved"] == f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{entry['version']}.tgz")
            require(re.fullmatch(r"sha512-[a-zA-Z0-9+/]{86}==", entry["integrity"]))
        else:
            require(path == "" or WORKSPACE.fullmatch(path))
        allowed = {"name", "version", "dependencies", "engines", "license"}
        if external:
            allowed.update({"resolved", "integrity"})
        if path == "":
            allowed.add("workspaces")
            declared = entry.get("workspaces", [])
            require(isinstance(declared, list) and (declared in (["packages/*"], ["apps/*"]) or
                    all(WORKSPACE.fullmatch(item) for item in declared)))
        require(set(entry) <= allowed)
        if "license" in entry:
            require(LICENSE.fullmatch(entry["license"]))
        node_resolve.manifest({"name": name.split("/")[-1], **entry}, external)


def npm_lock(raw, job):
    require(set(job) == {"review", "files", "original", "candidate"})
    require(all(isinstance(job[k], list) for k in ("original", "candidate")))
    require(isinstance(job["files"].get("package.json"), str))
    solved = node_resolve.regenerate(raw)
    tool = job["review"].get("tool", "npm")
    lock = base64.b64decode(solved["candidate"][node_resolve.LOCKS[tool]], validate=True)
    require(len(lock) <= MAX_LOCK)
    if tool == "npm":
        public_npm_lock(lock)
    return tool, solved[tool], lock, solved["sha256"]


def invalid_number(_):
    raise ValueError("invalid JSON number")


def resolve(pin):
    raw = read_job(pin)
    job = json.loads(raw.decode("utf8"), object_pairs_hook=unique, parse_constant=invalid_number)
    require(isinstance(job, dict) and isinstance(job["files"], dict))
    kind = job["review"]["kind"]
    if kind == "maven":
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        if job["review"].get("tool") == "Gradle":
            from gradle_import import checked
            result, _ = checked(job, pin, sealed)
            read_job(pin)
            return result
        from maven_project_worker import resolve_maven
        result = resolve_maven(raw, job, pin, sealed)
        read_job(pin)
        return result
    require(kind in ("pypi", "npm"))
    tool, version, lock, files = python_lock(job) if kind == "pypi" else npm_lock(raw, job)
    lock_name = pep621.locked_names(job["review"])[1] if tool == "pip" else node_resolve.LOCKS[tool]
    require(0 < len(lock) <= MAX_LOCK and VERSION.fullmatch(version) and files[lock_name] == sha(lock))
    require(set(files) == set(job["files"]) and all(PIN.fullmatch(v) for v in files.values()))
    read_job(pin)
    return dict(job_sha256=pin, tool=tool, version=version, lock=base64.b64encode(lock).decode(),
                lock_sha256=sha(lock), files=files)


def stop(*_):
    raise TimeoutError("project time budget")


if __name__ == "__main__":
    try:
        require(len(sys.argv) in (1, 2) and sys.flags.isolated and sys.dont_write_bytecode)
        signal.signal(signal.SIGALRM, stop)
        signal.alarm(110)
        private_worker(require)
        pin = sys.argv[1] if len(sys.argv) == 2 else sys.stdin.buffer.read(65).decode("ascii")
        result = resolve(pin)
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    except Exception:
        sys.exit("Offline project resolution held.")
