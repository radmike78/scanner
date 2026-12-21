"""Review static Python dependencies and resolve authorized wheel-only jobs."""
import base64
from datetime import datetime, timezone
from email.parser import BytesParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy/automation/image"))
import pythonlock
from provider import DIGEST, require, sha, unique
sys.path.pop(0)


def normalize(name):
    return re.sub(r"[-_.]+", "-", name.lower())


_NUMBER = r"(?:0|[1-9][0-9]{0,7})"
_RELEASE = rf"{_NUMBER}(?:[.]{_NUMBER}){{1,2}}"
_REQUIREMENT = re.compile(
    rf"([A-Za-z0-9][A-Za-z0-9._-]{{0,95}})(?:==({_RELEASE})|>=({_RELEASE}),<({_NUMBER}(?:[.]{_NUMBER}){{0,2}}))")


def requirement(text, targets, locked, *, normalized):
    """Return exact graph coordinates and change only the reviewed version or minimum."""
    match = _REQUIREMENT.fullmatch(text)
    require(match, "unsupported requirement")
    name, exact, minimum, upper = match.groups()
    key = normalize(name)
    require(pythonlock.PROJECT.fullmatch(key) and (not normalized or name == key), "invalid project name")
    version = locked.get(key) if locked is not None else exact
    require(version and re.fullmatch(_RELEASE, version), "missing locked dependency")
    old, new = targets.get(key, (version, version))
    require(old == version and re.fullmatch(_RELEASE, new), "changed locked dependency")
    if exact:
        require(version == exact, "direct pin mismatch")
    else:
        from pip._vendor.packaging.specifiers import SpecifierSet
        allowed = SpecifierSet(f">={minimum},<{upper}")
        require(allowed.contains(version) and allowed.contains(new), "outside reviewed bounds")
    updated = text
    if key in targets:
        updated = f"{name}=={new}" if exact else f"{name}>={new},<{upper}"
    return key, version, new, updated


def project(raw, targets, locked=None):
    require(0 < len(raw) <= 128 << 10, "invalid project size")
    document = tomllib.loads(raw.decode("utf-8"))
    meta = document["project"]
    require(isinstance(meta["name"], str) and meta["name"] and isinstance(meta["version"], str)
            and meta["version"] and not meta.get("dynamic")
            and not meta.get("optional-dependencies") and not document.get("dependency-groups"),
            "only static project dependencies supported")
    dependencies = meta["dependencies"]
    require(isinstance(dependencies, list) and 0 < len(dependencies) <= 64, "invalid direct dependencies")
    original, candidate = {}, {}
    output = raw
    for i, dependency in enumerate(dependencies):
        key, version, new, updated = requirement(dependency, targets, locked, normalized=False)
        require(key not in original, "duplicate dependency")
        original[key], candidate[key] = version, new
        if key in targets:
            require(raw.count(dependency.encode()) == 1, "ambiguous dependency")
            dependencies[i] = updated
            output = output.replace(dependency.encode(), updated.encode(), 1)
    # Reject matches in comments, escaped TOML values, or unrelated keys.
    require(len(output) <= 128 << 10 and tomllib.loads(output.decode("utf-8")) == document,
            "project edit changed other fields")
    return original, candidate, output


def flat(versions):
    return "".join(k + "==" + versions[k] + "\n" for k in sorted(versions)).encode()


def constrained(raw, graph, targets):
    """Derive candidate constraints independently from the approved graph."""
    require(0 < len(raw) <= 8192 and raw.endswith(b"\n"), "constraint size")
    selected = []
    previous = ""
    for row in raw.decode("ascii").split("\n")[:-1]:
        name, _, _, updated = requirement(row, targets, graph, normalized=True)
        require(name > previous, "constraint order")
        previous = name
        selected.append(updated)
    candidate = ("\n".join(selected) + "\n").encode("ascii")
    require(len(candidate) <= 8192, "candidate constraint size")
    return candidate


def locked_names(review):
    inputs = review["inputs"]
    if "pyproject.toml" in inputs:
        return "pyproject.toml", "requirements.lock"
    if "requirements.in" in inputs and ("requirements.lock" in inputs or
            ("requirements.txt" in inputs and review.get("compared_packages"))):
        return "requirements.in", ("requirements.lock" if "requirements.lock" in inputs else "requirements.txt")
    # Historical CLI projections describe edits to a TOML source.
    return None, None


def direct_requirements(raw, targets, locked=None):
    require(0 < len(raw) <= 8192 and raw.endswith(b"\n"), "direct requirements size")
    original = {}
    updated = {}
    output = []
    for line in raw.decode("ascii").split("\n")[:-1]:
        body, sep, _ = line.partition("#")
        require(all(c == "\t" or (" " <= c <= "~" and c not in "\\$") for c in line)
                and (not sep or not body or body.endswith((" ", "\t"))), "unsupported requirement")
        pin = body.strip()
        if not pin:
            output.append(line)
            continue
        name, version, new, replacement = requirement(pin, targets, locked, normalized=True)
        require(len(original) < 64 and name not in original, "invalid direct requirement")
        original[name], updated[name] = version, new
        output.append(line.replace(pin, replacement, 1))
    data = ("\n".join(output)+"\n").encode("ascii")
    require(original and len(data) <= 8192, "direct requirements size")
    return original, updated, data


def prepare(raw, review, baseline, pins, constraints=None):
    """Prepare an unapproved job from a reviewed, canonical hash lock."""
    manifest, lock_name = locked_names(review)
    parse = direct_requirements if manifest == "requirements.in" else project
    graph = {}
    previous = ""
    require(baseline.endswith(b"\n") and len(baseline) <= 8192, "invalid lock")
    for line in baseline.decode("ascii").split("\n")[:-1]:
        pin, separator, digest = line.partition(" --hash=sha256:")
        name, eq, version = pin.partition("==")
        filename = name.replace("-", "_") + "-" + version + "-py3-none-any.whl"
        require(separator and eq and previous < name and DIGEST.fullmatch(digest)
                and pins.get(filename) == digest, "unsupported lock")
        graph[name] = version
        previous = name
    direct, _, _ = parse(raw, review["targets"], graph if manifest else None)
    require(all(graph.get(k) == v for k, v in direct.items()), "direct pin mismatch")
    indirect = {k: v for k, v in graph.items() if k not in direct}
    pythonlock.check_graph(direct, indirect, pins)
    job = {"source": base64.b64encode(raw).decode(), "review": review, "transitive": indirect,
           "pins": pins, "baseline_lock_sha256": sha(baseline)}
    if constraints is not None:
        require(manifest, "constraints need source review")
        constrained(constraints, {**direct, **indirect}, review["targets"])
        job["constraints"] = base64.b64encode(constraints).decode()
    if manifest:
        # A range alone cannot identify the installed version. The resolver
        # verifies this projection against the reproduced hash lock.
        job["locked_direct"] = direct
        inputs = {manifest: sha(raw), lock_name: sha(baseline)}
        if constraints is not None:
            inputs["constraints.txt"] = sha(constraints)
        require(inputs == review["inputs"], "reviewed input mismatch")
    body = json.dumps(job, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    require(len(body) <= 512 << 10, "job quota")
    return body


def local_file(value, limit):
    path = Path(value)
    require(path.is_file() and not path.is_symlink(), "invalid input")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "file budget")
    return data


def validate_wheel(wheel, name, version):
    from pip._vendor.packaging.requirements import Requirement
    with ZipFile(wheel) as archive:
        entries = archive.infolist()
        require(len(entries) <= 4096 and sum(i.file_size for i in entries) <= 32 << 20
                and len(entries) == len(set(archive.namelist())), "wheel budget")
        expected = name.replace("-", "_") + "-" + version + ".dist-info/METADATA"
        require([n for n in archive.namelist() if n.endswith(".dist-info/METADATA")] == [expected]
                and archive.getinfo(expected).file_size <= 256 << 10, "ambiguous metadata")
        meta = BytesParser().parsebytes(archive.read(expected))
        require(not meta.defects and len(meta.get_all("Name", [])) == len(meta.get_all("Version", [])) == 1
                and normalize(meta["Name"]) == name and meta["Version"] == version, "wheel identity")
        # --no-index alone does not forbid a direct URL dependency.
        for row in meta.get_all("Requires-Dist", []):
            require(len(row) <= 4096 and not Requirement(row).url, "external dependency")


def solve(direct, transitive, pins, source):
    pythonlock.check_graph(direct, transitive, pins)
    require(source.is_dir() and not source.is_symlink(), "invalid wheel root")
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp).resolve()
        approved = stage / "approved"
        approved.mkdir(mode=0o700)
        total = 0
        for name, version in {**direct, **transitive}.items():
            filename = name.replace("-", "_") + "-" + version + "-py3-none-any.whl"
            path = source / filename
            require(not path.is_symlink() and path.is_file(), "invalid wheel")
            with path.open("rb") as stream:
                data = stream.read((16 << 20) + 1)
            total += len(data)
            require(len(data) <= 16 << 20 and total <= 64 << 20 and sha(data) == pins[filename],
                    "wheel quota or pin mismatch")
            wheel = approved / filename
            wheel.write_bytes(data)
            validate_wheel(wheel, name, version)
        constraints = stage / "constraints.txt"
        constraints.write_bytes(flat(transitive))
        output = stage / "resolution.json"
        subprocess.run([sys.executable, "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check",
                        "install", "--no-index", "--ignore-installed", "--no-cache-dir", "--dry-run",
                        "--only-binary=:all:", "--report", str(output), "--find-links", str(approved),
                        "--constraint", str(constraints), *flat(direct).decode().splitlines()],
                       env={"PIP_CONFIG_FILE": os.devnull, "HOME": tmp, "TMPDIR": tmp},
                       cwd=tmp, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=40, check=True)
        require(output.stat().st_size <= 2 << 20, "report quota")
        report = json.loads(output.read_bytes(), object_pairs_hook=unique)
        for item in report["install"]:
            download = item["download_info"]
            # Check the actual private stage before mapping its ephemeral
            # mount prefix to the fixed /approved identity used by the worker.
            prefix = approved.as_uri() + "/"
            require(download["url"].startswith(prefix), "unexpected origin")
            download["url"] = "file:///approved/" + download["url"][len(prefix):]
        return pythonlock.checked_lock(report, direct, transitive, pins)


def resolve(raw, approved_pin, source):
    require(len(raw) <= 512 << 10 and sha(raw) == approved_pin, "unapproved job")
    job = json.loads(raw, object_pairs_hook=unique)
    review = job["review"]
    require(review["kind"] == "pypi" and not review.get("holds")
            and not any(row.get("conflicts") for row in review.get("matches", []))
            and DIGEST.fullmatch(review["research"]), "review held")
    expiry = datetime.fromisoformat(review["expires"].replace("Z", "+00:00"))
    require(expiry > datetime.now(timezone.utc), "expired review")
    targets = review["targets"]
    require(0 < len(targets) <= 64, "empty proposal")
    original = base64.b64decode(job["source"], validate=True)
    from pip._vendor.packaging.specifiers import SpecifierSet
    from pip._vendor.packaging.version import Version
    import pip
    manifest, lock_name = locked_names(review)
    flat_source = manifest == "requirements.in"
    supported = "" if flat_source else tomllib.loads(original.decode())["project"].get("requires-python", "")
    require(SpecifierSet(supported).contains(".".join(map(str, sys.version_info[:3]))), "Python version mismatch")
    locked = job.get("locked_direct")
    require(locked is None or manifest and isinstance(locked, dict), "unexpected locked versions")
    before, after, updated = (direct_requirements if flat_source else project)(original, targets, locked)
    require(locked is None or locked == before, "locked dependencies mismatch")
    indirect = job["transitive"]
    pins = job["pins"]
    pythonlock.check_graph(before, indirect, pins)
    next_indirect = indirect.copy()
    for name, pair in targets.items():
        require(len(pair) == 2 and Version(pair[0]) < Version(pair[1]), "invalid replacement")
        if name not in before:
            require(indirect[name] == pair[0], "unmatched transitive")
            next_indirect[name] = pair[1]
    pythonlock.check_graph(after, next_indirect, pins)
    expected = {n.replace("-", "_") + "-" + v + "-py3-none-any.whl"
                for graph in (before, after, indirect, next_indirect) for n, v in graph.items()}
    require(set(pins) == expected, "unexpected material")
    projections = {}
    extra = {}
    if manifest:
        inputs = {manifest: sha(original), lock_name: job["baseline_lock_sha256"]}
        if before != after:
            projections[manifest] = (original, updated)
        if "constraints" in job:
            raw_constraints = base64.b64decode(job["constraints"], validate=True)
            inputs["constraints.txt"] = sha(raw_constraints)
            candidate = constrained(raw_constraints, {**before, **indirect}, targets)
            if candidate != raw_constraints:
                projections["constraints.txt"] = (raw_constraints, candidate)
            extra["candidate_constraints"] = base64.b64encode(candidate).decode()
            extra["candidate_constraints_sha256"] = sha(candidate)
        require(review.get("transitive", {}) == {k: targets[k] for k in targets.keys() & indirect.keys()},
                "transitive review mismatch")
        require(review.get("compared_packages") == len(before) + len(indirect), "review graph mismatch")
    else:
        require("constraints" not in job, "unexpected constraints")
        if before != after:
            projections["requirements.in"] = (flat(before), flat(after))
        if indirect != next_indirect:
            names = targets.keys() & indirect.keys()
            projections["requirements.txt"] = (flat({n: indirect[n] for n in names}),
                                              flat({n: next_indirect[n] for n in names}))
        inputs = {k: sha(v[0]) for k, v in projections.items()}
    require(review["inputs"] == inputs and len(review["files"]) == len(projections), "unreviewed projection")
    for row in review["files"]:
        old, new = projections.pop(row["name"])
        require(row["sha256"] == sha(old) and row["candidate_sha256"] == sha(new), "proposal changed")
        rebuilt = old
        ceiling = len(old)
        require(0 < len(row["edits"]) <= 64, "edit count")
        for edit in reversed(row["edits"]):
            start = edit["byte_offset"]
            end = start + len(edit["before"])
            require(edit["name"] == row["name"] and edit["sha256"] == row["sha256"]
                    and 0 <= start < end <= ceiling and old[start:end] == edit["before"].encode()
                    and pythonlock.RELEASE.fullmatch(edit["after"]), "edit mismatch")
            replacement = edit["after"].encode()
            require(sha(old[:start] + replacement + old[end:]) == edit["candidate_sha256"], "edit hash")
            rebuilt = rebuilt[:start] + replacement + rebuilt[end:]
            ceiling = start
        require(rebuilt == new, "review and source differ")
    previous = solve(before, indirect, pins, source)
    require(sha(previous) == job["baseline_lock_sha256"], "baseline drift")
    lock = solve(after, next_indirect, pins, source)
    require(expiry > datetime.now(timezone.utc), "expired review")
    return {**extra, "job_sha256": approved_pin, "pip": pip.__version__, "changes": targets,
            "original_sha256": sha(original), "candidate_sha256": sha(updated),
            "candidate_source": base64.b64encode(updated).decode(),
            "original_lock": previous.decode(), "candidate_lock": lock.decode(),
            "candidate_lock_sha256": sha(lock)}


if __name__ == "__main__":
    try:
        os.umask(0o077)
        payload = sys.stdin.buffer.read((512 << 10) + 1)
        if sys.argv[1:] == ["preview"]:
            sys.stdout.buffer.write(flat(project(payload, {})[0]))
        elif sys.argv[1] == "prepare":
            review_file, baseline_file, catalog_file, *other = sys.argv[2:]
            require(len(other) <= 1, "unexpected options")
            sys.stdout.buffer.write(prepare(payload,
                json.loads(local_file(review_file, 256 << 10), object_pairs_hook=unique),
                local_file(baseline_file, 8192),
                json.loads(local_file(catalog_file, 65536), object_pairs_hook=unique),
                local_file(other[0], 8192) if other else None))
        else:
            action, pin, root = sys.argv[1:]
            require(action == "resolve", "unsupported action")
            print(json.dumps(resolve(payload, pin, Path(root)), sort_keys=True))
    except Exception:
        sys.exit("PEP 621 review held. Check source, authorization, supported pins and offline dependencies.")
