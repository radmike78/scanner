"""Offline Node.js lock regeneration inside an externally authorized isolated job."""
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


LOCKS = {"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock"}


def native_lock(tool, files, materials):
    """Use only reviewed registry metadata in a fresh offline native solver cache."""
    require(tool in ("pnpm", "yarn") and set(files) == {"package.json"})
    source = decode(files["package.json"])
    root = manifest(source, False)
    require(not root.get("workspaces") and root.get("dependencies"))
    require(not any(field in source for field in ("pnpm", "installConfig", "dependenciesMeta")))
    node = shutil.which("node")
    cli = shutil.which(tool)
    require(node and cli and Path(cli).is_absolute())
    executable = Path(cli).resolve(strict=True)
    # Do not run Corepack, package-manager shims or project-local wrappers.
    require(executable.name in ({"pnpm.mjs", "pnpm.cjs"} if tool == "pnpm" else {"yarn.js"}))
    require(0 < len(materials) <= 256)
    with tempfile.TemporaryDirectory() as folder:
        stage = Path(folder)
        cache = stage / "cache"
        (stage / "package.json").write_text(json.dumps(root), encoding="utf8")
        env = {"PATH": str(Path(node).parent), "HOME": folder, "TMPDIR": folder,
               "CI": "true", "XDG_CACHE_HOME": str(cache), "XDG_CONFIG_HOME": str(stage / "config"),
               "NPM_CONFIG_USERCONFIG": os.devnull, "NPM_CONFIG_GLOBALCONFIG": str(stage / "empty-config")}
        options = dict(env=env, cwd=folder, check=True, stdin=subprocess.DEVNULL,
                       timeout=45, stderr=subprocess.DEVNULL)
        cmd = [node, str(executable)]
        version = subprocess.run(cmd + ["--version"], stdout=subprocess.PIPE, **options).stdout.decode().strip()
        require(version == ("11.25.0" if tool == "pnpm" else "1.22.22"))
        pm = source.get("packageManager", tool + "@" + version)
        require(pm == tool + "@" + version)
        integrities = set()
        names = set()
        for encoded in materials:
            item = material(encoded)
            name, ver = item["name"], item["version"]
            require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,95}", name) and name not in names)
            names.add(name)
            integrity = item["dist"]["integrity"]
            integrities.add(integrity)
            if tool == "pnpm":
                mirror = cache / "pnpm/v11/metadata/registry.npmjs.org"
                mirror.mkdir(parents=True, exist_ok=True)
                record = {"name": name, "versions": {ver: item}, "dist-tags": {"latest": ver}}
                (mirror / (name + ".jsonl")).write_text("{}\n" + json.dumps(record), encoding="utf8")
            else:
                # Classic's legacy cache path includes SHA-1. SHA-512 and the operator's
                # job digest are mandatory regardless of the cache key.
                digest = hashlib.sha1(base64.b64decode(encoded, validate=True), usedforsecurity=False).hexdigest()
                url = f"https://registry.yarnpkg.com/{name}/-/{name}-{ver}.tgz"
                remote = dict(resolved=url + "#" + digest, reference=url, type="tarball",
                              registry="npm", hash=digest, integrity=integrity)
                leaf = cache / "v6" / f"npm-{name}-{ver}-{digest}-integrity" / "node_modules" / name
                leaf.mkdir(parents=True)
                del item["dist"]
                record = dict(manifest=item, remote=remote, hash=digest, registry="npm")
                (leaf / "package.json").write_text(json.dumps(item), encoding="utf8")
                (leaf / ".yarn-metadata.json").write_text(json.dumps(record), encoding="utf8")
        flags = (["--lockfile-only", "--no-frozen-lockfile"] if tool == "pnpm" else
                 ["--no-default-rc", "--non-interactive", "--no-bin-links", "--cache-folder", str(cache)])
        subprocess.run(cmd + ["install", "--offline", "--ignore-scripts", *flags],
                       stdout=subprocess.DEVNULL, **options)
        path = stage / LOCKS[tool]
        require(0 < path.stat().st_size <= 96 << 10)
        data = path.read_bytes()
        found = re.findall(r"sha512-[A-Za-z0-9+/]{86}==", data.decode("ascii"))
        require(set(found) == integrities and len(found) == len(names))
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
    tool = review.get("tool", "npm")
    if tool == "npm":
        package_manager = decode(files["package.json"]).get("packageManager")
        require(package_manager is None or re.fullmatch(r"npm@11[.][0-9]+[.][0-9]+", package_manager))
    lock_name = LOCKS[tool]
    supplied = files.pop(lock_name)
    baseline, version = solve(files, job["original"])
    original = decode(baseline)
    if tool == "npm":
        source_lock = decode(supplied)
        require(source_lock["lockfileVersion"] == 3 and source_lock["packages"] == original["packages"])
    else:
        reproduced, native_version = native_lock(tool, files, job["original"])
        require(reproduced == supplied)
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
    if tool != "npm":
        candidate, new_version = native_lock(tool, files, job["candidate"])
        require(new_version == native_version)
        version = native_version
    files[lock_name] = candidate
    require(expires > datetime.now(timezone.utc))
    return {"job_sha256": sha(payload), tool: version, "changes": changes,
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
