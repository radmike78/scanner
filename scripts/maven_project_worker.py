"""Restricted evidence adapter for the operator-pinned, isolated Maven worker."""
import base64
from contextlib import ExitStack
import os
from pathlib import Path
import re

from java_project import GAV, compare, resolve
from java_trial import require, sha


LABEL = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}/)?pom[.]xml")
DIGEST = re.compile(r"[0-9a-f]{64}")


def check_repository(artifacts, sealed):
    """Check every selected descendant of the read-only operator volume.

    The separate replay helper binds normalized declarations to the approved
    job. The resolver rechecks the exact content hashes in its private scratch.
    Keep the worker's per-file limit even for larger internal repositories.
    """
    require(isinstance(artifacts, dict) and 0 < len(artifacts) <= 512)
    total = 0
    with sealed("approved-project", directory=True) as project, sealed("repository", project, True) as repo:
        for gav, pins in artifacts.items():
            match = GAV.fullmatch(gav)
            require(match and len(gav) <= 256 and ".." not in gav)
            require(isinstance(pins, list) and len(pins) == 2 and all(DIGEST.fullmatch(v) for v in pins))
            group, name, version = match.groups()
            parts = group.split(".")
            require(0 < len(parts) <= 24 and all(parts) and not name.endswith("."))
            with ExitStack() as stack:
                folder = repo
                for part in [*parts, name, version]:
                    folder = stack.enter_context(sealed(part, folder, True))
                for ext, limit in (("pom", 128 << 10), ("jar", 4 << 20)):
                    with sealed(f"{name}-{version}.{ext}", folder) as fd:
                        size = os.fstat(fd).st_size
                        total += size
                        require(0 < size <= limit and total <= 48 << 20)


def fingerprints(job, pin, result):
    """Use only hashes at the evidence boundary, including for module labels."""
    require(result["job_sha256"] == pin and result["maven"] == "3.9.11")
    require(result["status"] == "resolved_only_pending_application_and_security_tests")
    review = job["review"]
    require(result["changes"] == review["targets"])
    expected = dict(review["inputs"])
    require(set(expected) == set(job["files"]) == set(result["candidate"]))
    changed = set()
    for change in review["files"]:
        name = change["name"]
        require(name not in changed and expected[name] == change["sha256"])
        expected[name] = change["candidate_sha256"]
        changed.add(name)
    files, modules = {}, {}
    for name, content in result["candidate"].items():
        require(LABEL.fullmatch(name) and ".." not in name and len(content) <= 176 << 10)
        digest = sha(base64.b64decode(content, validate=True))
        require(digest == expected[name])
        files[sha(name.encode())] = digest
    requests = review.get("maven_modules") or {"pom.xml": review["maven_requests"]}
    require(0 < len(requests) <= 16 and requests.keys() == result["inventories"].keys())
    observed = {}
    for name, pair in requests.items():
        require(name in expected and len(pair) == 2)
        locks = result["inventories"][name]
        require(locks.keys() == {"original", "candidate"})
        values = [locks[k].encode("ascii") for k in ("original", "candidate")]
        before, after = (compare(request, raw, job["approved"]) for request, raw in zip(pair, values))
        require(before.keys() == after.keys())
        for key, old in before.items():
            if key in review["targets"]:
                change = [old, after[key]]
                require(change == review["targets"][key])
                observed[key] = change
            else:
                require(old == after[key])
        modules[sha(name.encode())] = [sha(data) for data in values]
    require(observed == review["targets"])
    require(len(files) == len(expected) and len(modules) == len(requests))
    return dict(job_sha256=pin, tool="Maven", version="3.9.11", files=files, modules=modules)


def resolve_maven(raw, job, pin, sealed):
    """Called only inside project_resolve's private worker and deadline."""
    require(len(raw) <= 4 << 20 and sha(raw) == pin)
    require(set(job) == {"review", "files", "approved"})
    review = job["review"]
    require(review["kind"] == "maven" and review["tool"] == "Maven")
    require(isinstance(job["files"], dict) and 0 < len(job["files"]) <= 16)
    require(all(LABEL.fullmatch(name) and ".." not in name for name in job["files"]))
    require(not review.get("holds") and not any(m.get("conflicts") for m in review.get("matches", [])))
    check_repository(job["approved"], sealed)
    repository = Path.cwd() / "approved-project" / "repository"
    result = resolve(raw, pin, Path.cwd() / "java-replay", Path.cwd() / "apache-maven-3.9.11", repository)
    check_repository(job["approved"], sealed)
    return fingerprints(job, pin, result)
