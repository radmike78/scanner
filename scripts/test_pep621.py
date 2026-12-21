"""PEP 621 projection and offline resolution tests. No package is installed."""
import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import hashlib
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
import zipfile

import pep621 as adapter


def sample_job(source, direct, indirect, pins, targets):
    rows = []
    for path, graph in [("requirements.in", direct), ("requirements.txt", indirect)]:
        changed = graph.keys() & targets.keys()
        if not changed:
            continue
        relevant = graph if path == "requirements.in" else {n: graph[n] for n in changed}
        after = {n: targets[n][1] if n in changed else v for n, v in relevant.items()}
        old = adapter.flat(relevant)
        edits = []
        for name in sorted(changed):
            start = old.index((name + "==").encode()) + len(name) + 2
            single = adapter.flat(dict(relevant, **{name: after[name]}))
            edits.append({"name": path, "sha256": adapter.sha(old), "byte_offset": start,
                          "before": relevant[name], "after": after[name], "candidate_sha256": adapter.sha(single)})
        rows.append({"name": path, "sha256": adapter.sha(old), "edits": edits,
                     "candidate_sha256": adapter.sha(adapter.flat(after))})
    review = {"kind": "pypi", "targets": targets, "research": "a" * 64,
              "expires": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
              "files": rows, "inputs": {r["name"]: r["sha256"] for r in rows}}
    graph = {**direct, **indirect}
    lock = ""
    for name, version in sorted(graph.items()):
        key = name.replace("-", "_") + "-" + version + "-py3-none-any.whl"
        lock += name + "==" + version + " --hash=sha256:" + pins[key] + "\n"
    return {"source": base64.b64encode(source).decode(), "transitive": indirect, "pins": pins,
            "review": review, "baseline_lock_sha256": adapter.sha(lock.encode())}


def fixture_wheel(folder, name, version, dependency=None):
    filename = name + "-" + version + "-py3-none-any.whl"
    info = name + "-" + version + ".dist-info/"
    with zipfile.ZipFile(folder / filename, "w") as archive:
        meta = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        if dependency:
            meta += "Requires-Dist: " + dependency + "\n"
        record = []
        for path, content in {
            info + "METADATA": meta + "\n",
            info + "WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            name + "/__init__.py": f"raise RuntimeError('unexpected import of {name} {version}')\n",
        }.items():
            data = content.encode()
            archive.writestr(path, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            record.append(f"{path},sha256={digest},{len(data)}\n")
        archive.writestr(info + "RECORD", "".join(record) + info + "RECORD,,\n")
    return {filename: adapter.sha((folder / filename).read_bytes())}


class Pep621(unittest.TestCase):
    def test_parser(self):
        source = b'[project]\nname="shop"\nversion="1"\ndependencies=["Sample_Pkg==1.0.0"]\n'
        old, new, data = adapter.project(source, {"sample-pkg": ["1.0.0", "1.1.0"]})
        self.assertEqual(adapter.flat(old), b"sample-pkg==1.0.0\n")
        self.assertEqual(adapter.flat(new), b"sample-pkg==1.1.0\n")
        self.assertEqual(data, source.replace(b"1.0.0", b"1.1.0"))
        for bad in (source.replace(b"==", b">="), source.replace(b"==", b" @ https://example.org/"),
                    source + b"dynamic=['dependencies']\n", source + b"# Sample_Pkg==1.0.0\n",
                    source.replace(b'"]', b'", "sample-pkg==1.0.1"]')):
            with self.assertRaises(ValueError):
                adapter.project(bad, {"sample-pkg": ["1.0.0", "1.1.0"]})

    @unittest.skipUnless(importlib.util.find_spec("pip"), "pip unavailable")
    def test_native(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            pins = {}
            for version in ("1.0.0", "1.1.0"):
                pins.update(fixture_wheel(folder, "client", version, "codec>=1,<2"))
                pins.update(fixture_wheel(folder, "codec", version))
            job = sample_job(b'[project]\nname="shop"\nversion="1"\ndependencies=["client==1.0.0"]\n',
                             {"client": "1.0.0"}, {"codec": "1.0.0"}, pins,
                             {"client": ["1.0.0", "1.1.0"], "codec": ["1.0.0", "1.1.0"]})
            body = json.dumps(job).encode()
            result = adapter.resolve(body, adapter.sha(body), folder)
            raw = base64.b64decode(job["source"])
            lock = result["original_lock"].encode()
            self.assertEqual(json.loads(adapter.prepare(raw, job["review"], lock, pins)), job)
            with self.assertRaises(ValueError):
                adapter.prepare(raw, job["review"], lock + lock, pins)
            self.assertIn("codec==1.1.0 --hash", result["candidate_lock"])
            self.assertIn("client==1.1.0 --hash", result["candidate_lock"])
            with self.assertRaises(ValueError):
                adapter.resolve(body, "0" * 64, folder)
            for field, value in (("holds", ["review held"]), ("expires", "2000-01-01T00:00:00Z"), ("files", [])):
                invalid = dict(job, review=dict(job["review"], **{field: value}))
                body = json.dumps(invalid).encode()
                with self.assertRaises(ValueError):
                    adapter.resolve(body, adapter.sha(body), folder)
            job["review"]["files"][0]["edits"][0]["byte_offset"] -= 1
            body = json.dumps(job).encode()
            with self.assertRaises(ValueError):
                adapter.resolve(body, adapter.sha(body), folder)
            pins.update(fixture_wheel(folder, "codec", "2.0.0"))
            with self.assertRaises(subprocess.CalledProcessError):
                adapter.solve({"client": "1.0.0"}, {"codec": "2.0.0"}, pins, folder)
            fixture_wheel(folder, "bad", "1.0.0", "codec @ https://example.org/remote.whl")
            with self.assertRaises(ValueError):
                adapter.validate_wheel(folder / "bad-1.0.0-py3-none-any.whl", "bad", "1.0.0")

    @unittest.skipUnless(os.getenv("KRINO_PEP621_WHEELS"), "pinned public regression wheels not supplied")
    def test_pinned_requests(self):
        lock = adapter.pythonlock
        job = sample_job(b'[project]\nname="shop"\nversion="1"\ndependencies=["requests==2.32.3"]\n',
                         {"requests": "2.32.3"}, dict(lock.TRANSITIVE, certifi="2024.6.2"),
                         lock.PINS, lock.VERSIONS)
        body = json.dumps(job).encode()
        folder = Path(os.environ["KRINO_PEP621_WHEELS"])
        result = adapter.resolve(body, adapter.sha(body), folder)
        self.assertIn("certifi==2026.11.20 --hash", result["candidate_lock"])
        self.assertIn("requests==2.32.4 --hash", result["candidate_lock"])
        print("Offline pip", result["pip"], "source", result["original_sha256"],
              "candidate", result["candidate_sha256"], "lock", result["candidate_lock_sha256"])


if __name__ == "__main__":
    unittest.main()
