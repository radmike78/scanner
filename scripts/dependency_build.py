"""Assemble reviewed Python/npm application bytes without executing customer code."""
import base64
import configparser
import csv
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from zipfile import ZipFile
import zlib

import project_resolve as resolver
from node_resolve import decode, manifest, material, require, sha

MAX_FILES = 2048
MAX_ONE = 16 << 20
MAX_TOTAL = 24 << 20
PART = re.compile(r"[@+A-Za-z_0-9][@A-Za-z_0-9.+-]{0,89}")
PRIVATE = re.compile(rb"-----BEGIN [A-Z0-9 ]{0,60}PRIVATE KEY-----"
                     rb"|\b(?:_authtoken|_password|client_secret|aws_secret_access_key)[\s\x22\x27]*[:=]", re.I)
AUTH_URL = re.compile(rb"(?:https?|git[+]https)://[^/\s]{1,256}@", re.I)


def route(path):
    parts = path.split("/")
    require(len(path) <= 200 and len(parts) <= 24 and all(PART.fullmatch(p) for p in parts))
    require(not path.lower().endswith((".pth", ".pyc", ".pyo", ".exe", ".dll", ".so", ".node", ".key",
                                      ".pfx", ".p12", ".dylib", ".wasm", ".sh", ".bat", ".ps1")))
    require(parts[-1].lower() not in ("sitecustomize.py", "usercustomize.py", "credentials", "credentials.json",
                                      "auth.json", "pip.conf", "npmrc", "id_rsa", "id_ed25519"))


class Tree:
    """Budget uncompressed bytes before staging. Refuse aliases or shadowed files."""
    def __init__(self):
        self.files = {}
        self.directories = {}
        self.names = set()
        self.size = 0

    def put(self, name, data):
        route(name)
        key = name.lower()
        require(isinstance(data, bytes) and len(data) <= MAX_ONE and len(self.files) < MAX_FILES
                and len(data) + self.size <= MAX_TOTAL and key not in self.names and key not in self.directories)
        require(not data.startswith((b"\x7fELF", b"MZ\x90\x00")) and not PRIVATE.search(data))
        parts = name.split("/")
        for count in range(1, len(parts)):
            parent = "/".join(parts[:count])
            normalized = parent.lower()
            require(normalized not in self.names and self.directories.setdefault(normalized, parent) == parent)
            require(len(self.directories) < 4096)
        self.names.add(key)
        self.files[name] = data
        self.size += len(data)


def approved_files(job, result):
    """Replay every edit on the original bytes and compare the complete manifest set."""
    files = {k: base64.b64decode(v, validate=True) for k, v in job["files"].items()}
    review = job["review"]
    require({k: sha(v) for k, v in files.items()} == review["inputs"])
    key = resolver.pep621.locked_names(review)[1] if result["tool"] == "pip" else resolver.node_resolve.LOCKS[result["tool"]]
    changed = {key}
    for row in review["files"]:
        name = row["name"]
        require(name not in changed and row["sha256"] == sha(files[name]))
        changed.add(name)
        original = data = files[name]
        limit = len(data)
        for edit in reversed(row["edits"]):
            start = edit["byte_offset"]
            before = edit["before"].encode("ascii")
            after = edit["after"].encode("ascii")
            end = start + len(before)
            require(0 <= start < end <= limit and original[start:end] == before)
            data = data[:start] + after + data[end:]
            limit = start
        require(sha(data) == row["candidate_sha256"])
        files[name] = data
    files[key] = base64.b64decode(result["lock"], validate=True)
    require(len(files[key]) <= resolver.MAX_LOCK)
    require(sha(files[key]) == result["lock_sha256"] and {k: sha(v) for k, v in files.items()} == result["files"])
    return files


def compare(stage, expected, skips, links):
    """Require exact installed content. Reject unexpected files and all other links."""
    seen = set()
    for file in stage.rglob("*"):
        path = file.relative_to(stage).as_posix()
        info = file.lstat()
        if stat.S_ISLNK(info.st_mode):
            require(path in links and file.resolve(strict=True) == (stage / links[path]).resolve(strict=True))
            seen.add(path)
        elif not stat.S_ISDIR(info.st_mode):
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_ONE)
            if path in skips:
                continue
            require(path in expected and info.st_size == len(expected[path]) and file.read_bytes() == expected[path])
            seen.add(path)
    require(seen == set(expected) | set(links))


def record_files(members, record):
    """Validate the wheel's original RECORD, including its path scope."""
    seen = set()
    require(len(members[record]) <= 1 << 20)
    for path, digest, size in csv.reader(io.StringIO(members[record].decode()), strict=True):
        require(path in members and path not in seen)
        seen.add(path)
        if path == record:
            require(not digest and not size)
        else:
            content = members[path]
            encoded = base64.urlsafe_b64encode(bytes.fromhex(sha(content))).decode().rstrip("=")
            require(digest == "sha256=" + encoded and size == str(len(content)))
    require(seen == set(members))


def python_files(root, job, lock, tree):
    require(len(lock) <= 8192 and lock.endswith(b"\n"))
    catalog = root / "wheels"
    catalog.mkdir()
    stage = root / "installed"
    stage.mkdir()
    expected, skips = {}, set()
    for row in lock.decode("ascii").splitlines():
        pin, digest = row.split(" --hash=sha256:")
        name, version = pin.split("==")
        stem = name.replace("-", "_") + "-" + version
        filename = stem + "-py3-none-any.whl"
        require(job["pins"][filename] == digest and re.fullmatch(r"[a-z0-9_]+-[0-9.]+-py3-none-any[.]whl", filename))
        with resolver.sealed("approved-project", directory=True) as folder, resolver.sealed("wheels", folder, True) as wheels:
            with resolver.sealed(filename, wheels) as fd, os.fdopen(fd, "rb", closefd=False) as stream:
                blob = stream.read(MAX_ONE + 1)
        require(len(blob) <= MAX_ONE and sha(blob) == digest)
        wheel = catalog / filename
        wheel.write_bytes(blob)
        resolver.pep621.validate_wheel(wheel, name, version)
        info = stem + ".dist-info/"
        with ZipFile(wheel) as archive:
            require(info + "RECORD" in archive.namelist())
            members = {}
            for part in archive.infolist():
                path = part.filename
                route(path.removesuffix("/"))
                top = path.split("/")[0]
                require(not top.endswith(".data") and top != "bin" and
                        (not top.endswith(".dist-info") or path.startswith(info)))
                if part.is_dir():
                    continue
                require(stat.S_IFMT(part.external_attr >> 16) in (0, stat.S_IFREG) and part.file_size <= MAX_ONE)
                data = archive.read(part)
                tree.put(path, data)
                members[path] = data
                if path != info + "RECORD":
                    expected[path] = data
            record_files(members, info + "RECORD")
            # pip writes interpreter-specific launchers. Never copy them or its
            # rewritten RECORD into the image. Retain the approved wheel record.
            if info + "entry_points.txt" in archive.namelist():
                require(len(members[info + "entry_points.txt"]) <= 65536)
                config = configparser.ConfigParser(interpolation=None)
                config.optionxform = str
                config.read_string(archive.read(info + "entry_points.txt").decode())
                for kind in ("console_scripts", "gui_scripts"):
                    for command in config[kind] if kind in config else ():
                        require(PART.fullmatch(command))
                        skips.add("bin/" + command)
            for generated in ("REQUESTED", "INSTALLER", "RECORD"):
                require(info + generated not in expected)
                skips.add(info + generated)
    (root / "requirements.lock").write_bytes(lock)
    subprocess.run([sys.executable, "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check",
                    "install", "--no-index", "--no-cache-dir", "--ignore-installed", "--only-binary=:all:",
                    "--no-compile", "--require-hashes", "--no-deps", "--find-links", str(catalog),
                    "--target", str(stage), "-r", "requirements.lock"],
                   cwd=root, env={"HOME": str(root), "TMPDIR": str(root), "PIP_CONFIG_FILE": os.devnull},
                   check=True, timeout=45, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    compare(stage, expected, skips, {})


def npm_files(root, job, manifests, tree):
    stage = root / "project"
    stage.mkdir()
    expected = {"package-lock.json": manifests["package-lock.json"]}
    resolver.public_npm_lock(expected["package-lock.json"])
    graph = decode(expected["package-lock.json"])["packages"]
    links = {key: value["resolved"] for key, value in graph.items() if value.get("link")}
    for name, raw in manifests.items():
        if name != "package-lock.json":
            require(name == "package.json" or re.fullmatch(r"(?:packages|apps)/[a-z0-9][a-z0-9_-]{0,62}/package[.]json", name))
            # Only the validated solver metadata enters the npm working directory.
            expected[name] = json.dumps(manifest(decode(raw), False)).encode()
        (stage / name).parent.mkdir(parents=True, exist_ok=True)
        (stage / name).write_bytes(expected[name])
    cache = []
    for encoded in job["candidate"]:
        meta = material(encoded)
        prefix = "node_modules/" + meta["name"]
        integrity = meta["dist"]["integrity"]
        require(graph[prefix]["integrity"] == integrity and graph[prefix]["version"] == meta["version"])
        cache.append({"integrity": integrity, "data": encoded})
        gz = zlib.decompressobj(31)
        blob = gz.decompress(base64.b64decode(encoded, validate=True), MAX_ONE)
        require(gz.eof and not gz.unused_data)
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as archive:
            for member in archive:
                require(member.name.startswith("package/") and (member.isdir() or member.isreg()))
                if member.isdir():
                    continue
                path = prefix + "/" + member.name.removeprefix("package/")
                data = archive.extractfile(member).read()
                tree.put(path, data)
                expected[path] = data
    node, npm = shutil.which("node"), shutil.which("npm")
    require(node and npm and Path(node).is_absolute() and Path(npm).is_absolute())
    env = {"PATH": str(Path(node).parent), "HOME": str(root), "TMPDIR": str(root),
           "NPM_CONFIG_USERCONFIG": os.devnull, "NPM_CONFIG_GLOBALCONFIG": str(root / "empty-config")}
    options = dict(env=env, check=True, timeout=45, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([node, Path(__file__).resolve().with_name("node_content.cjs"), npm],
                   cwd=root, input=json.dumps(cache).encode(), **options)
    subprocess.run([node, str(Path(npm).resolve()), "ci", "--offline", "--ignore-scripts", "--strict-peer-deps",
                    "--engine-strict", "--no-fund", "--no-audit", "--no-update-notifier", "--no-bin-links",
                    "--registry=https://registry.npmjs.org/", "--cache", str(root / "cache")],
                   cwd=stage, stdin=subprocess.DEVNULL, **options)
    compare(stage, expected, {"node_modules/.package-lock.json"}, links)
    # Flatten only authenticated workspace links. No host link survives.
    for dest, workspace in links.items():
        for key, data in list(tree.files.items()):
            if key.startswith(workspace + "/"):
                tree.put(dest + key[len(workspace):], data)


def build(sources, job, result, entry):
    """Called inside a network-denied, authorized worker. Never execute source bytes."""
    try:
        require(sys.flags.isolated and sys.dont_write_bytecode)
        resolver.private_worker(require)
        require(isinstance(sources, dict) and 0 < len(sources) <= 512 and sources[entry])
        pin = result["job_sha256"]
        require(decode(resolver.read_job(pin)) == job and job["review"]["kind"] in ("pypi", "npm"))
        expiry = datetime.fromisoformat(job["review"]["expires"].replace("Z", "+00:00"))
        require(expiry > datetime.now(timezone.utc) and not entry.startswith("-"))
        python = job["review"]["kind"] == "pypi"
        tree = Tree()
        for key, data in sources.items():
            require(key.endswith(".py") if python else key.endswith((".js", ".mjs", ".cjs")))
            require(len(key) <= 180 and len(data) <= 1 << 20 and not AUTH_URL.search(data))
            require(not {"node_modules", "__pycache__"}.intersection(key.lower().split("/")))
            tree.put(key, data)
        require(tree.size <= 4 << 20)
        tool = result["tool"]
        require(tool == ("pip" if python else job["review"].get("tool", "npm")) and not job["review"].get("holds"))
        require(not any(m.get("conflicts") for m in job["review"].get("matches", [])))
        manifests = approved_files(job, result)
        for key, data in manifests.items():
            require(not AUTH_URL.search(data))
            tree.put(key, data)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            if python:
                python_files(root, job, manifests[resolver.pep621.locked_names(job["review"])[1]], tree)
            else:
                if tool != "npm":
                    # Keep only the reviewed native lock in the final image. Materialize
                    # its single-version graph with npm ci and compare installed bytes.
                    npm_input = {"package.json": manifests["package.json"]}
                    native, version = resolver.node_resolve.native_lock(tool, npm_input, job["candidate"])
                    require(native == manifests[resolver.node_resolve.LOCKS[tool]] and version == result["version"])
                    lock, _ = resolver.node_resolve.solve(npm_input, job["candidate"])
                    manifests = {**npm_input, "package-lock.json": lock}
                npm_files(root, job, manifests, tree)
        resolver.read_job(pin)
        require(expiry > datetime.now(timezone.utc))
        return tree.files
    except Exception:
        raise ValueError("Application assembly held.") from None
