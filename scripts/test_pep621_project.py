"""Real source review and constraints replay. Approval metadata is test-only."""
import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest

import pep621 as worker
from test_pep621 import fixture_wheel


def review(files, targets, direct, count):
    rows = []
    for name in ("pyproject.toml", "requirements.in", "constraints.txt"):
        if name not in files:
            continue
        data = files[name]
        edits = []
        for pkg, (old, new) in targets.items():
            interval = re.search(re.escape(pkg.encode()) + rb">=([0-9.]+),<", data)
            if interval:
                old = interval[1].decode()
            marker = f"{pkg}=={old}".encode()
            if not interval and marker not in data:
                continue
            start = interval.start(1) if interval else data.index(marker) + len(pkg) + 2
            single = data[:start] + new.encode() + data[start + len(old):]
            edits.append(dict(name=name, sha256=worker.sha(data), byte_offset=start, before=old,
                              after=new, candidate_sha256=worker.sha(single)))
        if edits:
            candidate = data
            edits.sort(key=lambda e: e["byte_offset"])
            for edit in reversed(edits):
                start = edit["byte_offset"]
                candidate = candidate[:start] + edit["after"].encode() + candidate[start + len(edit["before"]):]
            rows.append(dict(name=name, sha256=worker.sha(data), edits=edits, candidate_sha256=worker.sha(candidate)))
    return dict(kind="pypi", files=rows, inputs={k: worker.sha(v) for k, v in files.items()}, targets=targets,
                research=worker.sha(b"developer test only"), compared_packages=count,
                transitive={k: v for k, v in targets.items() if k not in direct},
                expires=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat())


def lock(graph, pins):
    return "".join(name + "==" + version + " --hash=sha256:" +
                   pins[f"{name.replace('-', '_')}-{version}-py3-none-any.whl"] + "\n"
                   for name, version in sorted(graph.items())).encode()


class DirectRows(unittest.TestCase):
    def test_user_layout(self):
        from pep621 import direct_requirements
        raw = b"# pins\n\tweb==2.1 # web==2.1\n\napi==1.2\n"
        before, after, text = direct_requirements(raw, {"web": ["2.1", "2.2"]})
        self.assertEqual(before, {"api": "1.2", "web": "2.1"})
        self.assertEqual(after["web"], "2.2")
        self.assertEqual(text, raw.replace(b"2.1", b"2.2", 1))
        for bad in (b"# only\n", b"x==1.1 #\\\n", b"x==1.1#bad\n", b"x==1.1\n x==1.1\n",
                    b"-e .\n", b"-i x\n", b"x==1.1 # \x00\n", b"x==1.1 # \xc3\xa9\n"):
            with self.assertRaises(ValueError):
                direct_requirements(bad, {})


@unittest.skipUnless(importlib.util.find_spec("pip"), "pip unavailable")
class SourceReview(unittest.TestCase):
    def test_toml_intervals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pins = {}
            for version in ("1.3.0", "1.4.1"):
                pins.update(fixture_wheel(root, "frontend", version, "transport>=1,<2"))
            pins.update(fixture_wheel(root, "transport", "1.3.0"))
            baseline = lock({"frontend": "1.3.0", "transport": "1.3.0"}, pins)
            source = b'[project]\nname="shop"\nversion="1"\ndependencies=["frontend>=1.0,<2"]\n'
            targets = {"frontend": ["1.3.0", "1.4.1"]}
            constraints = b"frontend>=1.2,<1.5\ntransport>=1.0,<2\n"
            files = {"pyproject.toml": source, "requirements.lock": baseline, "constraints.txt": constraints}
            approved = review(files, targets, {"frontend"}, 2)
            job = worker.prepare(source, approved, baseline, pins, constraints)
            result = worker.resolve(job, worker.sha(job), root)
            self.assertEqual(base64.b64decode(result["candidate_source"]), source.replace(b"1.0", b"1.4.1"))
            self.assertEqual(base64.b64decode(result["candidate_constraints"]), constraints.replace(b"1.2", b"1.4.1"))
            self.assertEqual(result["candidate_lock"].encode(), lock({"frontend": "1.4.1", "transport": "1.3.0"}, pins))
            for bounds in (b">=1.4,<2", b">=1.0,<1.4.1", b">=1.0,<1.3", b">=1.0,<=2",
                           b">=1.0", b">=01.0,<2", b">=1.0,<2;extra", b">=1.0,<2.*"):
                with self.assertRaises(ValueError):
                    worker.project(source.replace(b">=1.0,<2", bounds), targets, {"frontend": "1.3.0"})
            with self.assertRaises(ValueError):
                worker.project(source, targets)
            with self.assertRaises(ValueError):
                worker.constrained(b"frontend>=1.0,<1.4.1\n", {"frontend": "1.3.0"}, targets)
            for change in ({"locked_direct": {"frontend": "1.2.0"}}, {"locked_direct": {}},
                           {"review": dict(approved, files=approved["files"][:1])}):
                tampered = json.dumps({**json.loads(job), **change}).encode()
                with self.assertRaises(ValueError):
                    worker.resolve(tampered, worker.sha(tampered), root)

    def test_multi_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pins = {}
            for v in ("1.0.0", "1.1.0"):
                pins.update(fixture_wheel(root, "frontend", v, "transport>=1,<2"))
                pins.update(fixture_wheel(root, "transport", v))
            source = b'[project]\nname="catalog"\nversion="1"\ndependencies=[\n "frontend==1.0.0",\n]\n'
            constraints = b"frontend==1.0.0\ntransport==1.0.0\n"
            baseline = lock({"frontend": "1.0.0", "transport": "1.0.0"}, pins)
            files = {"pyproject.toml": source, "requirements.lock": baseline, "constraints.txt": constraints}
            change = {k: ["1.0.0", "1.1.0"] for k in ("frontend", "transport")}
            approved = review(files, change, {"frontend"}, 2)

            def solve(r):
                job = worker.prepare(source, r, baseline, pins, constraints)
                return worker.resolve(job, worker.sha(job), root)

            result = solve(approved)
            self.assertEqual(base64.b64decode(result["candidate_source"]), source.replace(b"1.0.0", b"1.1.0"))
            self.assertEqual(base64.b64decode(result["candidate_constraints"]), constraints.replace(b"1.0.0", b"1.1.0"))
            self.assertEqual(result["candidate_lock"].encode(), lock({"frontend": "1.1.0", "transport": "1.1.0"}, pins))
            with self.assertRaises(ValueError):
                worker.prepare(source, approved, baseline, pins)
            for invalid in (dict(approved, transitive={}), dict(approved, compared_packages=1),
                            dict(approved, files=approved["files"][:1]), dict(approved, holds=["unsupported"])):
                with self.assertRaises(ValueError):
                    solve(invalid)
            for bad in (b"transport==1.1.0\n", b"transport==1.0.0\n" * 2, b"broken==1.0.0\n", b""):
                with self.assertRaises(ValueError):
                    worker.prepare(source, approved, baseline, pins, bad)
            del files["constraints.txt"]
            del change["frontend"]
            indirect = review(files, change, {"frontend"}, 2)
            self.assertEqual(indirect["files"], [])
            job = worker.prepare(source, indirect, baseline, pins)
            with self.assertRaises(ValueError):
                worker.resolve(job, worker.sha(job), root)
            del pins["frontend-1.1.0-py3-none-any.whl"]
            job = worker.prepare(source, indirect, baseline, pins)
            result = worker.resolve(job, worker.sha(job), root)
            self.assertEqual(result["candidate_lock"].encode(), lock({"frontend": "1.0.0", "transport": "1.1.0"}, pins))
            self.assertEqual(result["candidate_sha256"], worker.sha(source))

    @unittest.skipUnless(os.getenv("KRINO_PEP621_WHEELS"), "pinned wheels unavailable")
    def test_catalog_project(self):
        source = (b'[project]\nname = "catalog-sync"\nversion = "4.7.0"\nrequires-python = ">=3.11"\n'
                  b'dependencies = [\n    "certifi==2024.6.2",\n    "urllib3==2.5.0",\n    "idna==3.10",\n]\n')
        pins = {k: v for k, v in worker.pythonlock.PINS.items() if k.startswith(("certifi-", "idna-", "urllib3-"))}
        before = {"certifi": "2024.6.2", "idna": "3.10", "urllib3": "2.5.0"}
        targets = {"certifi": ["2024.6.2", "2026.11.20"]}
        constraints = b"certifi==2024.6.2\nidna==3.10\n"
        baseline = lock(before, pins)
        files = {"pyproject.toml": source, "requirements.lock": baseline, "constraints.txt": constraints}
        job = worker.prepare(source, review(files, targets, before, 3), baseline, pins, constraints)
        result = worker.resolve(job, worker.sha(job), Path(os.environ["KRINO_PEP621_WHEELS"]))
        self.assertEqual(result["candidate_lock"].encode(), lock(dict(before, certifi="2026.11.20"), pins))
        self.assertEqual(result["candidate_lock_sha256"], "7fe90ac42a67e1f067c6a9b5cf263bdabd5332e6ed4c302c3d1b169c8f0ee753")
        print("catalog-sync", result["pip"], result["candidate_sha256"], result["candidate_lock_sha256"])


if __name__ == "__main__":
    unittest.main()
