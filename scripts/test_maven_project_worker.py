"""Exercise restricted evidence and immutable offline repository boundaries."""
import base64
from contextlib import contextmanager, chdir
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from java_project_checks import fixture
from java_trial import sha
from maven_project_worker import check_repository, fingerprints, resolve_maven
from project_resolve import sealed


@contextmanager
def sample():
    with tempfile.TemporaryDirectory() as scratch, chdir(scratch):
        root = Path("approved-project")
        repo = root / "repository"
        job = fixture(repo)
        raw = json.dumps(job).encode()
        pin = sha(raw)
        (root / "job.json").write_bytes(raw)
        for path in root.rglob("*"):
            path.chmod(0o500 if path.is_dir() else 0o400)
        root.chmod(0o500)
        try:
            yield job, raw, pin, repo
        finally:
            root.chmod(0o700)
            for path in root.rglob("*"):
                if path.is_dir() and not path.is_symlink():
                    path.chmod(0o700)


def comparison(job, pin):
    # Local test data only. No Java runtime required for the output filter.
    candidate = {}
    for change in job["review"]["files"]:
        name = change["name"]
        data = base64.b64decode(job["files"][name])
        edit, = change["edits"]
        start = edit["byte_offset"]
        end = start + len(edit["before"])
        candidate[name] = base64.b64encode(data[:start] + edit["after"].encode() + data[end:]).decode()
    phases = {}
    for index, phase in enumerate(("original", "candidate")):
        rows = []
        for name, versions in job["review"]["targets"].items():
            gav = f"{name}:{versions[index]}"
            rows.append(" ".join([gav, *job["approved"][gav]]))
        phases[phase] = "\n".join(sorted(rows)) + "\n"
    return dict(job_sha256=pin, maven="3.9.11", changes=job["review"]["targets"], candidate=candidate,
                status="resolved_only_pending_application_and_security_tests",
                inventories={key: dict(phases) for key in job["review"]["maven_modules"]})


class MavenWorker(unittest.TestCase):
    def test_output(self):
        with sample() as (job, raw, pin, repo):
            example = comparison(job, pin)
            report = fingerprints(job, pin, example)
            self.assertEqual(set(report), {"job_sha256", "tool", "version", "files", "modules"})
            self.assertEqual(report["tool"], "Maven")
            self.assertEqual(report["files"], {sha(k.encode()): sha(base64.b64decode(v))
                                               for k, v in example["candidate"].items()})
            self.assertEqual(report["modules"], {sha(k.encode()): [sha(v[x].encode()) for x in ("original", "candidate")]
                                                 for k, v in example["inventories"].items()})
            for private in ("api/", "lab:", "pom.xml", "web/", "1.1.0", job["files"]["pom.xml"]):
                self.assertNotIn(private, json.dumps(report))

    def test_output_mismatch(self):
        with sample() as (job, raw, pin, repo):
            for changed in ("job", "file", "module", "lock", "target"):
                result = comparison(job, pin)
                if changed == "job":
                    result["job_sha256"] = "b"*64
                if changed == "file":
                    result["candidate"]["pom.xml"] = job["files"]["pom.xml"]
                if changed == "module":
                    del result["inventories"]["web/pom.xml"]
                if changed == "lock":
                    locks = result["inventories"]["api/pom.xml"]
                    locks["candidate"] = locks["original"]
                if changed == "target":
                    result["changes"] = {}
                with self.assertRaises(ValueError):
                    fingerprints(job, pin, result)

    def test_repository(self):
        with sample() as (job, raw, pin, repo):
            pins = job["approved"]
            check_repository(pins, sealed)
            jar = next(repo.rglob("*.jar"))
            jar.chmod(0o600)
            with self.assertRaises(ValueError):
                check_repository(pins, sealed)
            jar.chmod(0o400)
            jar.parent.chmod(0o700)
            with self.assertRaises(ValueError):
                check_repository(pins, sealed)
            jar.rename("external")
            jar.symlink_to(Path("external").resolve())
            jar.parent.chmod(0o500)
            with self.assertRaises(OSError):
                check_repository(pins, sealed)

    def test_invalid_scope(self):
        with sample() as (job, raw, pin, repo):
            with self.assertRaises(ValueError):
                resolve_maven(raw, job, "0" * 64, sealed)
            for field, value in (("kind", "npm"), ("tool", "Gradle"), ("holds", ["pending"]),
                                 ("matches", [{"conflicts": ["superseded"]}])):
                corrupt = deepcopy(job)
                corrupt["review"][field] = value
                encoded = json.dumps(corrupt).encode()
                with self.assertRaises(ValueError):
                    resolve_maven(encoded, corrupt, sha(encoded), sealed)
            for gav in ("x..y:lib:1.0.0", "lab:../lib:1.0.0", "lab:lib:latest"):
                with self.assertRaises(ValueError):
                    check_repository({gav: ["0"*64, "1"*64]}, sealed)


if __name__ == "__main__":
    unittest.main()
