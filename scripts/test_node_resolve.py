"""Run with python3 -B scripts/test_node_resolve.py on an isolated npm 11 host."""
import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import unittest

import node_resolve as solver


def encode(data):
    return base64.b64encode(data).decode()


def artifact(name, version, deps):
    metadata = json.dumps({"name": name, "version": version, "dependencies": deps}).encode()
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        entry = tarfile.TarInfo("package/package.json")
        entry.size = len(metadata)
        archive.addfile(entry, io.BytesIO(metadata))
    return encode(data.getvalue())


class NodeOffline(unittest.TestCase):
    def test_lock(self):
        npm = shutil.which("npm")
        if not npm or not shutil.which("node") or not (Path(npm).resolve().parents[1] / "node_modules/cacache").is_dir() or not subprocess.check_output([npm, "--version"], timeout=10).startswith(b"11."):
            self.skipTest("requires standalone npm 11 with bundled cacache")
        files = {
            "package.json": b'{"name":"shop","version":"1.0.0","workspaces":["packages/api"],"dependencies":{"client":"1.0.0"}}',
            "packages/api/package.json": b'{"name":"api","version":"1.0.0","dependencies":{"client":"1.0.0"}}',
        }
        original = [artifact("client", "1.0.0", {"codec": "^1.0.0"}), artifact("codec", "1.0.0", {})]
        candidate = [artifact("client", "1.0.1", {"codec": "^1.0.0"}), artifact("codec", "1.1.0", {})]
        changes = []
        for name, data in files.items():
            offset = data.rindex(b"1.0.0")
            changes.append({"name": name, "sha256": solver.sha(data),
                            "candidate_sha256": solver.sha(data[:offset] + b"1.0.1" + data[offset + 5:]),
                            "edits": [{"byte_offset": offset, "before": "1.0.0", "after": "1.0.1"}]})
        files["package-lock.json"], version = solver.solve(files, original)
        review = {"research": solver.sha(b"fixture"), "expires": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                  "inputs": {name: solver.sha(data) for name, data in files.items()},
                  "files": changes, "kind": "npm",
                  "targets": {"client": ["1.0.0", "1.0.1"], "codec": ["1.0.0", "1.1.0"]}}
        raw = json.dumps({"review": review, "files": {k: encode(v) for k, v in files.items()},
                          "original": original, "candidate": candidate}).encode()
        for invalid in ({"expires": "2001-01-01T00:00:00Z"}, {"holds": ["review required"]}):
            bad = json.loads(raw)
            bad["review"].update(invalid)
            with self.assertRaises(ValueError):
                solver.regenerate(json.dumps(bad).encode())
        output = solver.regenerate(raw)
        self.assertEqual(output["changes"], review["targets"])
        self.assertEqual(output["npm"], version)
        self.assertNotEqual(output["sha256"]["package-lock.json"], review["inputs"]["package-lock.json"])
        print("Offline npm", version, "changed", output["changes"])
        incompatible = [original[0], artifact("codec", "2.0.0", {})]
        with self.assertRaises(subprocess.CalledProcessError):
            solver.solve({k: v for k, v in files.items() if not k.endswith("-lock.json")}, incompatible)
        held = subprocess.run([sys.executable, "-B", solver.__file__, hashlib.sha256(raw).hexdigest()],
                              input=raw + b" ", capture_output=True, timeout=5)
        self.assertNotEqual(held.returncode, 0)
        self.assertEqual(held.stdout, b"")

    def test_mixed_managers(self):
        manifest = b'{"name":"test","version":"1.0.0","packageManager":"pnpm@11.25.0"}'
        files = {"package.json":manifest,"package-lock.json":b"{}"}
        review = dict(kind="npm", research="d"*64, expires="2099-01-01T00:00:00Z",
                      targets={"example":["1.0.0","1.0.1"]}, inputs={k:solver.sha(v) for k,v in files.items()})
        with self.assertRaises(ValueError):
            solver.regenerate(json.dumps(dict(review=review,files={k:encode(v) for k,v in files.items()})).encode())

    def test_sources(self):
        for spec in ("../outside", "git+ssh://example.org/x", "https://example.org/a.tgz"):
            with self.assertRaises(ValueError):
                solver.material(artifact("pkg", "1.0.0", {"codec": spec}))


if __name__ == "__main__":
    unittest.main()
