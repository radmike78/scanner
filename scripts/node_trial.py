"""Closed npm CI trial. No customer source, external hooks or network access."""
import base64
from datetime import datetime, timedelta, timezone
import gzip
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from node_isolation import private_worker
import node_resolve as solver
from node_resolve import decode, require, sha
sys.path.pop(0)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def b64(data):
    return base64.b64encode(data).decode()


# All application files and both dependency implementations are local,
# reviewed literals. Deliberately wrong arithmetic tests quarantine.
APP = b"""'use strict'
const price = require('pricing')
const rows = [[125, 4], [75, 7], [0, 2], [5, 1]]
process.stdout.write(JSON.stringify(rows.map(([cents, count]) => price(cents, count))))
"""
EXPECTED = [500, 525, 0, 5]
VERSIONS = {"original": ("1.0.0", "1.0.0"), "candidate": ("1.0.1", "1.1.0"),
            "regression": ("1.0.2", "1.1.0")}


def inputs(phase):
    pricing, scale = VERSIONS[phase]
    direct = {"pricing": pricing}
    sources = {"package.json": encode(dict(name="store", version="1.0.0",
                                           workspaces=["packages/api"], dependencies=direct)),
               "packages/api/package.json": encode(dict(name="api", version="1.0.0", dependencies=direct))}
    packages = {
        "pricing": {"package.json": encode(dict(name="pricing", version=pricing, dependencies={"scale": "^1.0.0"})),
                    "index.js": b"module.exports = (value, n) => require('scale')(value, n)\n"},
        "scale": {"package.json": encode(dict(name="scale", version=scale)),
                  "index.js": b"module.exports = (v, n) => v * n\n"},
    }
    if phase == "regression":
        packages["pricing"]["index.js"] = b"module.exports = (value, n) => require('scale')(value, n) + 1\n"
    return sources, packages


def tree_pins(sources, packages):
    files = {**sources, "packages/api/transaction.cjs": APP}
    for name, package in packages.items():
        for filename, data in package.items():
            files["node_modules/" + name + "/" + filename] = data
    return {name: sha(data) for name, data in files.items()}


SOURCE_PINS = {
    "original": "d805569fcac6c5c8a6eb4cae4e2ef2e8c1ca17f420475bec1a668bbbfdc88108",
    "candidate": "abbadc74d13b5e88dc46f7020609c5a3f054d8cb7bc2ea333fb459ab01b9ab2d",
    "regression": "77c111303a9f26c3189ca8a688c8a819065f8f16eab0d3a381aac2fe50fdf99b",
}


def archive(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for filename, data in sorted(files.items()):
            entry = tarfile.TarInfo("package/" + filename)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    with io.BytesIO() as buffer:
        with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as gz:
            gz.write(raw.getvalue())
        return b64(buffer.getvalue())


def approved(phase):
    sources, packages = inputs(phase)
    pins = tree_pins(sources, packages)
    require(sha(encode(pins)) == SOURCE_PINS[phase])
    return sources, packages, [archive(files) for files in packages.values()]


def review(original, candidate, before, after, phase):
    # Deliberately controlled test review. The resolver sees the same
    # input shape as an exported project review, never an actual approval.
    edits = []
    for name, data in original.items():
        if name == "package-lock.json":
            continue
        offset = data.index(b'"pricing":"') + len(b'"pricing":"')
        edit = dict(name=name, sha256=sha(data), byte_offset=offset, before="1.0.0",
                    after=VERSIONS[phase][0], candidate_sha256=sha(candidate[name]))
        edits.append(dict(name=name, sha256=sha(data), candidate_sha256=sha(candidate[name]), edits=[edit]))
    proposal = dict(kind="npm", research=sha(b"controlled trial only"),
                    expires=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                    inputs={name: sha(data) for name, data in original.items()}, files=edits,
                    targets={name: ["1.0.0", ver] for name, ver in zip(("pricing", "scale"), VERSIONS[phase], strict=True)})
    job = encode(dict(review=proposal, files={k: b64(v) for k, v in original.items()},
                      original=before, candidate=after))
    result = solver.regenerate(job)
    manifests = {k: base64.b64decode(v, validate=True) for k, v in result["candidate"].items()}
    lock = manifests.pop("package-lock.json")
    require(manifests == candidate and result["job_sha256"] == sha(job))
    return lock, result, proposal


def check_lock(sources, packages, materials, lock):
    # Compare the solver result to the entire two-package graph, not just
    # the requested top-level version. No alternative URL can reach npm ci.
    root = decode(sources["package.json"])
    api = decode(sources["packages/api/package.json"])
    require(api.pop("name") == "api")
    records = {"": root, "node_modules/api": {"resolved": "packages/api", "link": True},
               "packages/api": api}
    content = []
    for name, data in zip(packages, materials, strict=True):
        spec = solver.material(data)
        require(spec["name"] == name)
        dist = spec.pop("dist")
        spec.pop("name")
        records["node_modules/" + name] = dict(spec, resolved=dist["tarball"], integrity=dist["integrity"])
        content.append({"integrity": dist["integrity"], "data": data})
    require(decode(lock) == dict(name="store", version="1.0.0", lockfileVersion=3, requires=True, packages=records))
    return content


def verify_files(stage, phase, lock, pins):
    files = {}
    seen_links = set()
    workspace = "node_modules/api"
    directories = {"node_modules", "node_modules/pricing", "node_modules/scale", "packages", "packages/api"}
    for path in stage.rglob("*"):
        key = str(path.relative_to(stage))
        if path.is_symlink():
            require(key == workspace and path.resolve(strict=True) == stage / "packages/api")
            seen_links.add(key)
        elif path.is_dir():
            require(key in directories)
        else:
            require(path.is_file() and path.stat().st_size <= 128 << 10)
            if key == "node_modules/.package-lock.json":
                # npm's internal cache can contain timestamps. It is never
                # the application lock or part of the retained artifact.
                continue
            files[key] = sha(path.read_bytes())
    require(seen_links == {workspace} and files.pop("package-lock.json") == sha(lock))
    require(files == pins and sha(encode(files)) == SOURCE_PINS[phase])
    versions = {name: decode((stage / "node_modules" / name / "package.json").read_bytes())["version"]
                for name in ("pricing", "scale")}
    require(list(versions.values()) == list(VERSIONS[phase]))
    identity = dict(files=files, lock_sha256=sha(lock), links={workspace: "packages/api"})
    return dict(versions=versions, lock_sha256=sha(lock), artifact_sha256=sha(encode(identity)))


def runtime():
    node = shutil.which("node")
    npm = shutil.which("npm")
    require(node and npm and Path(node).is_absolute() and Path(npm).is_absolute())
    return Path(node).resolve(), Path(npm).resolve()


def install(root, phase, lock, restarts):
    sources, packages, materials = approved(phase)
    content = check_lock(sources, packages, materials, lock)
    pins = tree_pins(sources, packages)
    stage = root / "application"
    stage.mkdir()
    for name, data in {**sources, "package-lock.json": lock, "packages/api/transaction.cjs": APP}.items():
        path = stage / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    node, npm = runtime()
    env = {"PATH": str(node.parent), "HOME": str(root), "TMPDIR": str(root),
           "NPM_CONFIG_USERCONFIG": "/dev/null", "NPM_CONFIG_GLOBALCONFIG": str(root / "empty-config")}
    launch = dict(env=env, timeout=30, stderr=subprocess.DEVNULL, check=True)
    subprocess.run([node, HERE / "node_content.cjs", npm], input=encode(content), cwd=root,
                   stdout=subprocess.DEVNULL, **launch)
    subprocess.run([node, npm, "ci", "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
                    "--no-bin-links", "--strict-peer-deps", "--engine-strict", "--no-update-notifier",
                    "--cache", root / "cache", "--registry=https://registry.npmjs.org/"],
                   cwd=stage, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, **launch)
    baseline = verify_files(stage, phase, lock, pins)
    tests = []
    for _ in range(1 + restarts):
        result = subprocess.run([node, "--permission", "--allow-fs-read=" + str(stage),
                                 "--no-addons", "--no-global-search-paths", "--disable-proto=throw",
                                 "--max-old-space-size=64", "packages/api/transaction.cjs"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, cwd=stage, **launch)
        values = decode(result.stdout)
        require(isinstance(values, list) and len(values) == len(EXPECTED) and all(type(x) is int for x in values))
        require(verify_files(stage, phase, lock, pins) == baseline)
        tests.append(dict(baseline, passed=values == EXPECTED, transactions=len(values), results=values))
    return tests


def trial(scenario):
    require(scenario in ("candidate", "regression"))
    node, _ = runtime()
    version = subprocess.check_output([node, "--version"], env={}, timeout=5).decode().strip()
    require(version.startswith("v24."))
    original, _, before = approved("original")
    updated, _, after = approved(scenario)
    lock, npm_version = solver.solve(original, before)
    original["package-lock.json"] = lock
    candidate_lock, result, proposal = review(original, updated, before, after, scenario)
    require(result["npm"] == npm_version)
    with tempfile.TemporaryDirectory() as private:
        base = Path(private).resolve()
        start = base / "baseline"
        start.mkdir()
        baseline, = install(start, "original", lock, 0)
        require(baseline["passed"])
        work = base / "build"
        work.mkdir()
        passed = False
        try:
            candidate, restart = install(work, scenario, candidate_lock, 1)
            passed = candidate["passed"] and restart["passed"]
        finally:
            # Failure always removes the trial from the active build path.
            # Recovery re-installs the original lock into clean scratch.
            disposition = "held" if passed else "quarantined"
            work.rename(base / disposition)
            restore = base / "restore"
            restore.mkdir()
            recovered, = install(restore, "original", lock, 0)
            require(baseline == recovered)
        require(candidate == restart and passed == (scenario == "candidate"))
    return dict(schema="krino.node-trial/v1", scenario=scenario, npm=npm_version, node=version,
                disposition=disposition, independently_qualified=False, release_authorized=False,
                phases=dict(original=baseline, candidate=candidate, restart=restart, recovery=recovered),
                evidence="Controlled local packages and review. Application test only.",
                approval=False, production_deployment=False, expect=EXPECTED, review=proposal,
                job_sha256=result["job_sha256"], locks={"original": decode(lock), "candidate": decode(candidate_lock)},
                content_sha256={"original": SOURCE_PINS["original"], "candidate": SOURCE_PINS[scenario]})


if __name__ == "__main__":
    try:
        private_worker(require)
        chosen, = sys.argv[1:]
        sys.stdout.buffer.write(encode(trial(chosen)))
    except Exception:
        sys.exit("Node trial held. Check isolated worker limits, approved tools and trial identity.")
