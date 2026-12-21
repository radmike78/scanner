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
    rows, empty = {}, False
    for line in data.decode("ascii").splitlines():
        if not line or line in COMMENTS:
            continue
        gav, config = line.split("=")
        if gav == "empty" and not config:
            require(not empty)
            empty = True
            continue
        require(config == "compileClasspath,runtimeClasspath" and GAV.fullmatch(gav))
        name, version = gav.rsplit(":", 1)
        require(name not in rows and len(rows) < 32 and ".." not in gav)
        rows[name] = version
    require(rows)
    return rows


CATALOG = "gradle/libs.versions.toml"


def declarations(files, versions):
    aliases = {}
    if CATALOG in files:
        import tomllib
        catalog = tomllib.loads(files[CATALOG].decode("utf-8"))
        require(set(catalog) == {"versions", "libraries"})
        for alias, row in catalog["libraries"].items():
            key = re.sub("[-_]", ".", alias)
            require(set(row) == {"module", "version"} and set(row["version"]) == {"ref"} and key not in aliases)
            aliases[key] = row["module"] + ":" + catalog["versions"][row["version"]["ref"]]
    key, = files.keys() - {CATALOG, "gradle.lockfile"}
    require(key in ("build.gradle", "build.gradle.kts"))
    block = re.search(r"\bdependencies\s*\{([^{}]+)\}\s*\Z", files[key].decode("ascii"))
    require(block)
    roots = set()
    for row in block[1].splitlines():
        line = row.strip()
        if not line:
            continue
        alias = re.fullmatch(r"implementation\(libs\.([a-z][A-Za-z0-9.]+)\)", line)
        if alias:
            require(alias[1] in aliases)
            gav = aliases.pop(alias[1])
        else:
            match = re.fullmatch(r"""implementation(?:\s+'([^']+)'|\s+"([^"]+)"|\s*\("([^"]+)"\))""", line)
            require(match)
            gav = "".join(match.groups(""))
        require(GAV.fullmatch(gav))
        name, version = gav.rsplit(":", 1)
        require(name not in roots and versions.get(name) == version)
        roots.add(name)
    require(roots and not aliases)
    return roots


def edges(data, gav, versions):
    # A native Gradle result is authoritative only within this supported subset.
    # Reject metadata that would need mediation, exclusions or variant selection.
    descriptor(data, gav)
    dependencies = set()
    for dep in ET.fromstring(data).findall("{*}dependencies/*"):
        require(dep.findtext("{*}scope", "compile").strip() == "compile")
        require(dep.findtext("{*}optional", "false").strip() == "false")
        name = dep.findtext("{*}groupId").strip() + ":" + dep.findtext("{*}artifactId").strip()
        require(versions.get(name) == dep.findtext("{*}version").strip())
        dependencies.add(name)
    return dependencies


def closed_graph(roots, dependencies):
    reached, visiting = set(), set()

    def visit(name):
        require(name not in visiting and name in dependencies)
        if name in reached:
            return
        visiting.add(name)
        for child in dependencies[name]:
            visit(child)
        visiting.remove(name)
        reached.add(name)

    for root in roots:
        visit(root)
    require(reached == dependencies.keys())


def verified_libraries(repo, versions, approved, roots):
    from java_build import libraries
    lines, dependencies = [], {}
    for name, version in versions.items():
        gav = f"{name}:{version}"
        group, artifact, _ = GAV.fullmatch(gav).groups()
        pom = repo.joinpath(*group.split("."), artifact, version, f"{artifact}-{version}.pom")
        require(pom.resolve(strict=True) == pom)
        data = read(pom, 128 << 10)
        require(sha(data) == approved[gav][0])
        dependencies[name] = edges(data, gav, versions)
        lines.append(" ".join([gav, *approved[gav]]))
    closed_graph(roots, dependencies)
    return libraries(repo, "\n".join(sorted(lines)), approved)


def changed(row, data):
    require(row["sha256"] == sha(data))
    require(0 < len(data) <= 128 << 10 and 0 < len(row["edits"]) <= 32)
    limit = len(data)
    for edit in reversed(row["edits"]):
        start = edit["byte_offset"]
        before, after = edit["before"].encode("ascii"), edit["after"].encode("ascii")
        end = start + len(before)
        require(0 <= start < end <= limit and data[start:end] == before)
        require(re.fullmatch(rb"[0-9.]{5,26}", before) and re.fullmatch(rb"[0-9.]{5,26}", after))
        data, limit = data[:start] + after + data[end:], start
    require(sha(data) == row["candidate_sha256"])
    return data


def reviewed_graphs(job):
    r = job["review"]
    require(r["kind"] == "maven" and r["tool"] == "Gradle" and not r.get("holds"))
    require(not any(m.get("conflicts") for m in r.get("matches", [])))
    require(re.fullmatch(r"[a-f0-9]{64}", r["research"]))
    require(datetime.fromisoformat(r["expires"].replace("Z", "+00:00")) > datetime.now(timezone.utc))
    files = {k: base64.b64decode(v, validate=True) for k, v in job["files"].items()}
    fingerprints = {k: sha(v) for k, v in files.items()}
    require(r["inputs"] == fingerprints and 2 <= len(files) <= 3)
    require(1 <= len(r["files"]) <= 2)
    updated = dict(files)
    seen = set()
    for row in r["files"]:
        key = row["name"]
        require(key in ("build.gradle", "build.gradle.kts", CATALOG) and key not in seen)
        seen.add(key)
        updated[key] = changed(row, files[key])
        fingerprints[key] = sha(updated[key])
    original = graph(files["gradle.lockfile"])
    candidate = original.copy()
    for name, pair in r["targets"].items():
        require(name in original and isinstance(pair, list) and len(pair) == 2)
        require(isinstance(pair[1], str) and GAV.fullmatch(name + ":" + pair[1]))
        candidate[name] = pair[1]
    require({k: [v, candidate[k]] for k, v in original.items() if v != candidate[k]} == r["targets"])
    roots = declarations(files, original)
    require(roots == declarations(updated, candidate))
    require(roots.intersection(r["targets"]))
    require(r.get("transitive", {}) == {k: v for k, v in r["targets"].items() if k not in roots})
    require(set(job["approved"]) == {f"{k}:{v}" for g in (original, candidate) for k, v in g.items()})
    return original, candidate, roots, fingerprints


def checked(job, pin, sealed):
    require(set(job) == {"review", "files", "approved", "candidate_lock"})
    original, candidate, roots, fingerprints = reviewed_graphs(job)
    lock = base64.b64decode(job["candidate_lock"], validate=True)
    require(graph(lock) == candidate)
    check_repository(job["approved"], sealed)
    repo = Path.cwd() / "approved-project/repository"
    verified_libraries(repo, original, job["approved"], roots)
    libs = verified_libraries(repo, candidate, job["approved"], roots)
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
