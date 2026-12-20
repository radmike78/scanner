"""Exercise the isolated CLI with disposable, locally reviewed inputs only."""
import base64
from contextlib import contextmanager
import ctypes.util
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import project_resolve as worker
from test_node_resolve import artifact, encode
from test_pep621 import fixture_wheel
from test_pep621_project import lock, review


@contextmanager
def approved(data, with_wheels=False):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        project = root / "approved-project"
        project.mkdir()
        path = project / "job.json"
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        path.write_bytes(raw)
        path.chmod(0o400)
        if with_wheels:
            (project / "wheels").mkdir()
        project.chmod(0o500)
        try:
            yield root, path, worker.sha(raw)
        finally:
            project.chmod(0o700)
            if (project / "wheels").exists():
                (project / "wheels").chmod(0o700)


def invoke(root, pin):
    return subprocess.run([sys.executable, "-IB", worker.__file__, pin], capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=120, cwd=root)


class ProjectWorker(unittest.TestCase):
    def test_lock_filter(self):
        package = dict(name="catalog", version="1.0.0")
        for unexpected in (dict(private="sensitive"), dict(resolved="file:/tmp/internal"),
                           dict(dependencies={"plugin": "https://invalid.example"}), dict(scripts={"install": "x"})):
            doc = dict(package, lockfileVersion=3, requires=True, packages={"": {**package, **unexpected}})
            with self.assertRaises(ValueError):
                worker.public_npm_lock(json.dumps(doc).encode())

    def test_sealed_files(self):
        with approved(b"customer private data") as (root, path, pin):
            with worker.sealed(path) as fd:
                self.assertEqual(os.fstat(fd).st_size, path.stat().st_size)
            path.chmod(0o600)
            with self.assertRaises(ValueError), worker.sealed(path):
                self.fail("writable input")
            path.chmod(0o400)
            (root / "link").symlink_to(path)
            with self.assertRaises(OSError), worker.sealed(root / "link"):
                self.fail("link followed")
            os.link(path, root / "alias")
            with self.assertRaises(ValueError), worker.sealed(path):
                self.fail("hardlink accepted")

    def test_private_failure(self):
        for payload in (b'{"private":"must remain secret"}', b'{"review":1,"review":2}', b'{"files":NaN}'):
            with approved(payload) as (root, _, pin):
                run = invoke(root, pin)
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(run.stdout, b"")
                self.assertEqual(run.stderr, b"Offline project resolution held.\n")

    def setUp(self):
        if self._testMethodName in ("test_python", "test_npm"):
            if not (sys.platform == "linux" and os.geteuid() and ctypes.util.find_library("seccomp")):
                self.skipTest("requires non-root Linux and libseccomp")

    def checked(self, root, pin, tool, key):
        result = invoke(root, pin)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        data = json.loads(result.stdout)
        self.assertEqual(set(data), {"job_sha256", "tool", "lock", "lock_sha256", "files", "version"})
        self.assertEqual(data["job_sha256"], pin)
        self.assertEqual(data["tool"], tool)
        lock_bytes = base64.b64decode(data["lock"], validate=True)
        self.assertEqual(worker.sha(lock_bytes), data["lock_sha256"])
        self.assertEqual(data["files"][key], data["lock_sha256"])
        self.assertLessEqual(len(lock_bytes), worker.MAX_LOCK)
        return lock_bytes

    @unittest.skipUnless(importlib.util.find_spec("pip"), "pip unavailable")
    def test_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            pins = {}
            for version in ("1.0.0", "1.1.0"):
                pins.update(fixture_wheel(source, "catalog", version))
            before = {"catalog": "1.0.0"}
            project = b'[project]\nname="warehouse"\nversion="4.0"\ndependencies=["catalog==1.0.0"]\n'
            files = {"pyproject.toml": project, "requirements.lock": lock(before, pins)}
            job = dict(review=review(files, {"catalog": ["1.0.0", "1.1.0"]}, before, 1),
                       pins=pins, files={k: encode(v) for k, v in files.items()})
            with approved(job, True) as (root, path, pin):
                wheels = path.parent / "wheels"
                for filename in pins:
                    shutil.copyfile(source / filename, wheels / filename)
                    (wheels / filename).chmod(0o400)
                wheels.chmod(0o500)
                self.assertNotEqual(invoke(root, "0" * 64).returncode, 0)
                result = self.checked(root, pin, "pip", "requirements.lock")
                self.assertEqual(result, lock({"catalog": "1.1.0"}, pins))
                path.chmod(0o600)
                path.write_bytes(b"{}")
                path.chmod(0o400)
                self.assertNotEqual(invoke(root, pin).returncode, 0)

    def test_npm(self):
        npm = shutil.which("npm")
        if not npm or not shutil.which("node") or not (Path(npm).resolve().parents[1] / "node_modules/cacache").is_dir() or not subprocess.check_output([npm, "--version"], timeout=10).startswith(b"11."):
            self.skipTest("requires standalone npm 11 with bundled cacache")
        source = b'{"name":"store","version":"4.0.0","dependencies":{"catalog":"1.0.0"}}'
        updated = source.replace(b"1.0.0", b"1.1.0")
        original = [artifact("catalog", "1.0.0", {})]
        candidate = [artifact("catalog", "1.1.0", {})]
        baseline, _ = worker.node_resolve.solve({"package.json": source}, original)
        files = {"package.json": source, "package-lock.json": baseline}
        row = dict(name="package.json", sha256=worker.sha(source), candidate_sha256=worker.sha(updated))
        edit = dict(row, byte_offset=source.index(b"1.0.0"), before="1.0.0", after="1.1.0")
        proposal = dict(kind="npm", research=worker.sha(b"developer test"),
                        expires=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                        targets={"catalog": ["1.0.0", "1.1.0"]}, inputs={k: worker.sha(v) for k, v in files.items()},
                        files=[dict(row, edits=[edit])])
        job = dict(review=proposal, files={k: encode(v) for k, v in files.items()}, original=original, candidate=candidate)
        with approved(job) as (root, path, pin):
            data = self.checked(root, pin, "npm", "package-lock.json")
            self.assertEqual(json.loads(data)["packages"]["node_modules/catalog"]["version"], "1.1.0")


if __name__ == "__main__":
    unittest.main()
