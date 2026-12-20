"""Check an operator-pinned Gradle lock pair without running build scripts.

The offline Gradle run happens in the project owner's build environment.
Only its reviewed, single-module compile/runtime graph crosses this boundary.
"""
import base64
from datetime import datetime, timezone
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from java_project import GAV, descriptor
from java_trial import read, require, sha
from maven_project_worker import check_repository

COMMENTS = {
    "# This is a Gradle generated file for dependency locking.",
    "# Manual edits can break the build and are not advised.",
    "# This file is expected to be part of source control."
}


def graph(data):
    require(0 < len(data) <= 96 << 10)
    rows = {}
    for line in data.decode("ascii").splitlines():
        if not line or line in COMMENTS:
            continue
        gav, config = line.split("=")
        if gav == "empty" and not config:
            continue
        require(config == "compileClasspath,runtimeClasspath" and GAV.fullmatch(gav))
        name, version = gav.rsplit(":", 1)
        require(name not in rows and len(rows) < 32 and ".." not in gav)
        rows[name] = version
    require(rows)
    return rows


def verified_libraries(repo, versions, approved):
    from java_build import libraries
    lines = []
    for name, version in versions.items():
        gav = f"{name}:{version}"
        group, artifact, _ = GAV.fullmatch(gav).groups()
        pom = repo.joinpath(*group.split("."), artifact, version, f"{artifact}-{version}.pom")
        require(pom.resolve(strict=True) == pom)
        data = read(pom, 128 << 10)
        descriptor(data, gav)
        require(not ET.fromstring(data).findall("{*}dependencies/*"))
        lines.append(" ".join([gav, *approved[gav]]))
    return libraries(repo, "\n".join(sorted(lines)), approved)


def checked(job, pin, sealed):
    require(set(job) == {"review", "files", "approved", "candidate_lock"})
    r = job["review"]
    require(r["kind"] == "maven" and r["tool"] == "Gradle" and not r.get("holds"))
    require(not any(m.get("conflicts") for m in r.get("matches", [])))
    require(re.fullmatch(r"[a-f0-9]{64}", r["research"]))
    require(datetime.fromisoformat(r["expires"].replace("Z", "+00:00")) > datetime.now(timezone.utc))
    files = {k: base64.b64decode(v, validate=True) for k, v in job["files"].items()}
    fingerprints = {k: sha(v) for k, v in files.items()}
    require(r["inputs"] == fingerprints and len(files) == 2)
    row, = r["files"]
    key = row["name"]
    require(key in ("build.gradle", "build.gradle.kts") and row["sha256"] == fingerprints[key])
    data = files[key]
    require(0 < len(data) <= 128 << 10 and 0 < len(row["edits"]) <= 32)
    limit = len(data)
    for edit in reversed(row["edits"]):
        start = edit["byte_offset"]
        before, after = edit["before"].encode("ascii"), edit["after"].encode("ascii")
        end = start + len(before)
        require(0 <= start < end <= limit and data[start:end] == before)
        data, limit = data[:start] + after + data[end:], start
    require(sha(data) == row["candidate_sha256"])
    fingerprints[key] = sha(data)
    lock = base64.b64decode(job["candidate_lock"], validate=True)
    original, candidate = graph(files["gradle.lockfile"]), graph(lock)
    require(set(original) == set(candidate))
    require({k: [v, candidate[k]] for k, v in original.items() if v != candidate[k]} == r["targets"])
    # The Go planner separately verifies the complete grammar and target edits.
    # Accept literal implementation declarations only, no catalogs or extra scopes.
    for source, versions in ((files[key], original), (data, candidate)):
        text = source.decode("ascii")
        require("dependencies" in text)
        declarations = [row.strip() for row in text.split("dependencies", 1)[1].strip().strip("{}").splitlines() if row.strip()]
        require(len(declarations) == len(versions))
        expected = {f"{name}:{v}" for name, v in versions.items()}
        for declaration in declarations:
            gav, = re.findall(r"""['"]([^'"]+)['"]""", declaration)
            require(declaration.startswith("implementation") and gav in expected)
            expected.remove(gav)
    check_repository(job["approved"], sealed)
    require(set(job["approved"]) == {f"{k}:{v}" for g in (original, candidate) for k, v in g.items()})
    repo = Path.cwd() / "approved-project/repository"
    verified_libraries(repo, original, job["approved"])
    libs = verified_libraries(repo, candidate, job["approved"])
    fingerprints["gradle.lockfile"] = sha(lock)
    # Version is this import adapter's contract, never a claimed Gradle binary.
    receipt = dict(job_sha256=pin, tool="Gradle", version="1.0", lock=job["candidate_lock"],
                   lock_sha256=sha(lock), files=fingerprints)
    return receipt, libs


def build(sources, job, result, entry):
    from java_build import group_sources, compile_module, application
    from project_resolve import read_job, sealed
    receipt, (libraries, external) = checked(job, result["job_sha256"], sealed)
    require(receipt == result)
    groups, selected = group_sources(sources, {}, ["pom.xml"], entry)
    classes = compile_module(groups[selected], libraries, external, "21", entry)
    read_job(result["job_sha256"])
    return {"application.jar": application(classes, entry, libraries), **libraries}
