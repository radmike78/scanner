"""Offline npm lock regeneration inside an externally authorized isolated job."""
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib


def require(condition):
    if not condition:
        raise ValueError("npm scope, package or graph mismatch")


def unique(items):
    result = dict(items)
    require(len(result) == len(items))
    return result


def decode(data):
    return json.loads(data.decode("utf8"), object_pairs_hook=unique)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def package(name):
    require(len(name) <= 214 and name not in ("node_modules", "constructor", "prototype"))
    require(re.fullmatch(r"(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*", name))


def manifest(doc, external):
    package(doc["name"])
    version = r"(0|[1-9][0-9]{0,7})(\.(0|[1-9][0-9]{0,7})){2}"
    require(re.fullmatch(version, doc["version"]))
    if not external:
        require(not doc.get("devDependencies"))
    for field in ("peerDependencies", "optionalDependencies", "overrides",
                  "resolutions", "bundleDependencies", "bundledDependencies", "os", "cpu", "libc",
                  "devEngines", "peerDependenciesMeta", "bin", "directories", "gypfile"):
        require(not doc.get(field))
    if external:
        require(not doc.get("workspaces"))
        require(not set(doc.get("scripts", {})).intersection({"preinstall", "install", "postinstall"}))
    if "license" in doc:
        require(re.fullmatch(r"[a-zA-Z0-9.+() -]{1,120}", doc["license"]))
    for key, spec in doc.get("engines", {}).items():
        require(key in ("node", "npm") and re.fullmatch(r"[0-9<>=~^.*x| -]{1,80}", spec))
    for key, spec in doc.get("dependencies", {}).items():
        package(key)
        require(re.fullmatch(("[~^]?" if external else "") + version, spec))
    # Never stage scripts, URLs, npm configuration or submitted build code.
    return {k: doc[k] for k in ("name", "version", "dependencies", "workspaces", "engines", "license") if k in doc}


def material(encoded):
    raw = base64.b64decode(encoded, validate=True)
    require(0 < len(raw) <= 4 << 20)
    gzip = zlib.decompressobj(31)
    data = gzip.decompress(raw, 16 << 20)
    require(gzip.eof and not gzip.unused_data)
    found = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for count, entry in enumerate(archive):
            parts = entry.name.split("/")
            require(count < 4096 and parts[0] == "package" and not set(parts).intersection({"", ".", "..", "node_modules"}))
            require((entry.isdir() or entry.isreg()) and not entry.issparse() and "\\" not in entry.name)
            require(entry.name not in ("package/binding.gyp", "package/npm-shrinkwrap.json", "package/.npmrc"))
            if entry.name == "package/package.json":
                require(found is None and entry.isreg() and 0 < entry.size <= 128 << 10)
                found = manifest(decode(archive.extractfile(entry).read()), True)
    require(found)
    name, version = found["name"], found["version"]
    url = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
    found["dist"] = {"tarball": url, "integrity": "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()}
    return found


def solve(files, materials):
    require(0 < len(materials) <= 256)
    docs = [material(item) for item in materials]
    require(len({d["name"] for d in docs}) == len(docs))
    workspaces = decode(files["package.json"]).get("workspaces", [])
    require(isinstance(workspaces, list) and len(workspaces) <= 14)
    if workspaces in (["packages/*"], ["apps/*"]):
        # Only the authenticated local tree exists when npm resolves this pattern.
        prefix = workspaces[0][:-1]
        workspaces = sorted(k.removesuffix("/package.json") for k in files
                            if k.startswith(prefix) and k.endswith("/package.json"))
        require(0 < len(workspaces) <= 14)
    require(all(re.fullmatch("(?:packages|apps)/[a-z0-9][a-z0-9_-]{0,62}", w) for w in workspaces))
    paths = {"package.json", *(w + "/package.json" for w in workspaces)}
    require(len(paths) == 1 + len(workspaces) and paths == set(files))
    with tempfile.TemporaryDirectory() as root:
        stage = Path(root)
        for name in paths:
            m = manifest(decode(files[name]), False)
            require(name == "package.json" or not m.get("workspaces"))
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            (stage / name).write_text(json.dumps(m), encoding="utf8")
        node = shutil.which("node")
        npm = shutil.which("npm")
        require(node and npm)
        env = {"PATH": str(Path(node).parent), "HOME": root, "TMPDIR": root,
               "NPM_CONFIG_USERCONFIG": "/dev/null", "NPM_CONFIG_GLOBALCONFIG": str(stage / "empty-config")}
        options = dict(cwd=root, env=env, timeout=45, check=True, stderr=subprocess.DEVNULL)
        subprocess.run([node, Path(__file__).resolve().with_name("node_cache.cjs"), npm],
                       input=json.dumps(docs).encode(), stdout=subprocess.DEVNULL, **options)
        cmd = [node, str(Path(npm).resolve())]
        version = subprocess.run(cmd + ["--version"], stdout=subprocess.PIPE, **options).stdout.decode().strip()
        require(version.startswith("11."))
        subprocess.run(cmd + ["install", "--package-lock-only", "--lockfile-version=3", "--offline",
                              "--ignore-scripts", "--strict-peer-deps", "--engine-strict", "--no-fund", "--no-audit",
                              "--no-update-notifier", "--no-bin-links", "--registry=https://registry.npmjs.org/",
                              "--cache", str(stage / "cache")], stdout=subprocess.DEVNULL, **options)
        lock = stage / "package-lock.json"
        require(lock.stat().st_size <= 128 << 10)
        data = lock.read_bytes()
    packages = decode(data)["packages"]
    for item in docs:
        entry = packages["node_modules/" + item["name"]]
        require(entry["version"] == item["version"] and entry["integrity"] == item["dist"]["integrity"])
        require(entry["resolved"] == item["dist"]["tarball"])
    require(len(packages) == len(docs) + 1 + 2 * len(workspaces))
    return data, version


def regenerate(payload):
    job = decode(payload)
    review = job["review"]
    require(review["kind"] == "npm" and 0 < len(review["targets"]) <= 256)
    require(not review.get("holds") and not any(m.get("conflicts") for m in review.get("matches", [])))
    require(re.fullmatch("[0-9a-f]{64}", review["research"]))
    expires = datetime.fromisoformat(review["expires"].replace("Z", "+00:00"))
    require(expires > datetime.now(timezone.utc))
    files = {name: base64.b64decode(raw, validate=True) for name, raw in job["files"].items()}
    require(2 <= len(files) <= 16 and all(0 < len(v) <= 128 << 10 for v in files.values()))
    require({key: sha(value) for key, value in files.items()} == review["inputs"])
    original = decode(files.pop("package-lock.json"))
    baseline, version = solve(files, job["original"])
    require(original["lockfileVersion"] == 3 and original["packages"] == decode(baseline)["packages"])
    expected = {name: decode(data) for name, data in files.items()}
    for doc in expected.values():
        for name, version_pin in doc.get("dependencies", {}).items():
            if name in review["targets"]:
                before, after = review["targets"][name]
                require(before == version_pin)
                doc["dependencies"][name] = after
    for change in review["files"]:
        name = change["name"]
        data = files[name]
        require(sha(data) == change["sha256"])
        require(0 < len(change["edits"]) <= 256)
        for edit in reversed(change["edits"]):
            require(0 < len(edit["before"]) <= 128 and 0 < len(edit["after"]) <= 128)
            start = edit["byte_offset"]
            end = start + len(edit["before"])
            require(0 <= start < end and data[start:end] == edit["before"].encode())
            data = data[:start] + edit["after"].encode() + data[end:]
        require(sha(data) == change["candidate_sha256"])
        files[name] = data
    require({k: decode(v) for k, v in files.items()} == expected)
    candidate, second = solve(files, job["candidate"])
    after = decode(candidate)["packages"]
    before = original["packages"]
    require(second == version and set(before) == set(after))
    changes = {}
    for path, old in before.items():
        if path.startswith("node_modules/") and old != after[path]:
            pair = [old["version"], after[path]["version"]]
            require(pair[0] != pair[1])
            changes[path[len("node_modules/"):]] = pair
    require(changes == review["targets"])
    files["package-lock.json"] = candidate
    require(expires > datetime.now(timezone.utc))
    return {"job_sha256": sha(payload), "npm": version, "changes": changes,
            "candidate": {k: base64.b64encode(v).decode() for k, v in files.items()},
            "sha256": {k: sha(v) for k, v in files.items()}}


if __name__ == "__main__":
    try:
        os.umask(0o077)
        raw = sys.stdin.buffer.read((32 << 20) + 1)
        require(len(raw) <= 32 << 20 and len(sys.argv) == 2 and sha(raw) == sys.argv[1])
        print(json.dumps(regenerate(raw), sort_keys=True))
    except Exception:
        sys.exit("Offline npm resolution held. Check approved pins, supported inputs and compatibility.")
