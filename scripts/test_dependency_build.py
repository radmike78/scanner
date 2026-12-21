"""Offline, inert application build regressions through the actual worker entry point."""
import base64
import ctypes.util
import importlib.util
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import dependency_build as assembly
import node_trial as node
from test_pep621_project import review, lock
from test_pep621 import fixture_wheel
from test_project_resolve import approved


class Build(unittest.TestCase):
    def test_tree(self):
        tree = assembly.Tree()
        tree.put("src/main.py", b"pass")
        for bad in ("src", "SRC/MAIN.PY", "Src/extra.py", "src/main.py/extra", "sitecustomize.py", "../out", "app/.env",
                    "/tmp/a", "node_modules/thing.node", "src/evil.pth", "a\\b", "a//b", "id_ed25519"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tree.put(bad, b"held")
        with self.assertRaises(ValueError):
            tree.put("data.txt", b"client_secret = hidden")
        for budget in ("MAX_FILES", "MAX_TOTAL", "MAX_ONE"):
            with patch.object(assembly, budget, 1), self.assertRaises(ValueError):
                tree.put("more", b"held")

    def test_candidate_binding(self):
        source, original, updated = b"version=1", b"old", b"new"
        files = {"package.json": source, "package-lock.json": original}
        row = dict(name="package.json", sha256=node.sha(source), candidate_sha256=node.sha(b"version=2"),
                   edits=[dict(byte_offset=8, before="1", after="2")])
        proposal = dict(inputs={k: node.sha(v) for k, v in files.items()}, files=[row])
        job = dict(files={k: node.b64(v) for k, v in files.items()}, review=proposal)
        result = dict(tool="npm", lock=node.b64(updated), lock_sha256=node.sha(updated),
                      files={"package.json": row["candidate_sha256"], "package-lock.json": node.sha(updated)})
        self.assertEqual(assembly.approved_files(job, result)["package.json"], b"version=2")
        for bad in (dict(result, files={}), dict(result, lock=node.b64(original))):
            with self.assertRaises(ValueError):
                assembly.approved_files(job, bad)
        row["edits"][0]["byte_offset"] -= 1
        with self.assertRaises(ValueError):
            assembly.approved_files(job, result)

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "extra").write_bytes(b"other")
            with self.assertRaises(ValueError):
                assembly.compare(path, {"extra": b"wrong"}, set(), {})
            (path / "alias").symlink_to("extra")
            with self.assertRaises(ValueError):
                assembly.compare(path, {"extra": b"other"}, set(), {})
        for record in (b"", b"../outside,,\n", b"RECORD,,\n", b"code.py,sha256=x,3\nRECORD,,\n"):
            with self.assertRaises(ValueError):
                assembly.record_files({"RECORD": record, "code.py": b"abc"}, "RECORD")

    def invoke(self, root, pin, entry, files):
        request = dict(job_sha256=pin, sources={k: node.b64(v) for k, v in files.items()}, entry=entry)
        proc = subprocess.run([sys.executable, "-IB", Path(__file__).with_name("application_build.py").resolve()],
                              cwd=root, input=node.encode(request), capture_output=True, timeout=200)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        output = json.loads(proc.stdout)
        tree = {k: base64.b64decode(v, validate=True) for k, v in output["files"].items()}
        self.assertEqual(output["resolution"]["job_sha256"], pin)
        for key, digest in output["resolution"]["files"].items():
            self.assertEqual(node.sha(tree[key]), digest)
        for key, value in files.items():
            self.assertEqual(tree[key], value)
        return tree

    @unittest.skipUnless(os.getenv("KRINO_PEP621_WHEELS"), "pinned wheels unavailable")
    def test_python(self):
        for manifest, lock_name in (("pyproject.toml", "requirements.lock"), ("requirements.in", "requirements.txt"),
                                    ("requirements.in", "requirements.lock")):
            with self.subTest(manifest=manifest, lock=lock_name):
                self.python_case(manifest, lock_name)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() and ctypes.util.find_library("seccomp")
                         and importlib.util.find_spec("pip"), "requires non-root Linux, libseccomp and pip")
    def test_python_intervals(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            pins = {}
            for version in ("1.3.0", "1.4.1"):
                pins.update(fixture_wheel(source, "frontend", version, "transport>=1,<2"))
                pins.update(fixture_wheel(source, "transport", version))
            targets = {k: ["1.3.0", "1.4.1"] for k in ("frontend", "transport")}
            files = {"requirements.in": b"  frontend>=1.0,<2  # preserve\n",
                     "constraints.txt": b"frontend>=1.2,<1.5\ntransport>=1.1.1,<2\n",
                     "requirements.txt": lock({k: v[0] for k, v in targets.items()}, pins)}
            job = dict(review=review(files, targets, {"frontend"}, 2), pins=pins,
                       files={k: node.b64(v) for k, v in files.items()})
            with approved(job, True) as (root, path, pin):
                wheels = path.parent / "wheels"
                for name in pins:
                    shutil.copyfile(source / name, wheels / name)
                    (wheels / name).chmod(0o400)
                wheels.chmod(0o500)
                tree = self.invoke(root, pin, "app.py", {"app.py": b"raise RuntimeError('must never run')\n"})
            self.assertEqual(tree["requirements.in"], b"  frontend>=1.4.1,<2  # preserve\n")
            self.assertEqual(tree["constraints.txt"], b"frontend>=1.4.1,<1.5\ntransport>=1.4.1,<2\n")
            self.assertEqual(tree["requirements.txt"], lock({k: v[1] for k, v in targets.items()}, pins))
            for name in targets:
                self.assertIn(b"1.4.1", tree[name + "/__init__.py"])

    def python_case(self, manifest, lock_name):
        source = b'[project]\nname="shipping"\nversion="3.0"\ndependencies=["requests==2.32.3"]\n'
        graph = assembly.resolver.pep621.pythonlock
        before = dict(graph.TRANSITIVE, certifi="2024.6.2", requests="2.32.3")
        if manifest == "requirements.in":
            source = b"# Direct dependencies\n\nrequests==2.32.3  # app client\n"
        files = {manifest: source, lock_name: lock(before, graph.PINS),
                 "constraints.txt": b"certifi==2024.6.2\n"}
        proposal = review(files, graph.VERSIONS, {"requests"}, len(before))
        job = dict(review=proposal, pins=graph.PINS, files={k: node.b64(v) for k, v in files.items()})
        with approved(job, True) as (root, path, pin):
            target = path.parent / "wheels"
            for name in graph.PINS:
                shutil.copyfile(Path(os.environ["KRINO_PEP621_WHEELS"]) / name, target / name)
                (target / name).chmod(0o400)
            target.chmod(0o500)
            tree = self.invoke(root, pin, "src/app.py", {"src/app.py": b"raise Exception('must never run')\n"})
            self.assertIn("requests/__init__.py", tree)
            self.assertIn("certifi/cacert.pem", tree)
            self.assertIn(b"2.32.4", tree[manifest])
            self.assertEqual(tree["constraints.txt"], b"certifi==2026.11.20\n")
            self.assertFalse(any(k.startswith("bin/") for k in tree))
            self.assertEqual(tree[lock_name], lock(dict(before, requests="2.32.4", certifi="2026.11.20"), graph.PINS))

    def native_case(self, tool, executable):
        binary = shutil.which(tool)
        if not binary or Path(binary).resolve().name not in executable:
            self.skipTest("requires standalone " + tool + " JavaScript executable in the worker")
        node_bin = shutil.which("node")
        npm_bin = shutil.which("npm")
        if not (node_bin and npm_bin and sys.platform == "linux" and os.geteuid() and ctypes.util.find_library("seccomp")
                and (Path(npm_bin).resolve().parents[1] / "node_modules/cacache").is_dir()
                and subprocess.check_output([npm_bin, "--version"], timeout=10).startswith(b"11.")):
            self.skipTest("requires non-root Linux, libseccomp and standalone npm 11")
        if subprocess.check_output([node_bin, Path(binary).resolve(), "--version"], timeout=15).strip() != (
                b"11.25.0" if tool == "pnpm" else b"1.22.22"):
            self.skipTest("requires pinned native CLI version")
        from test_node_resolve import artifact
        source = b'{"name":"shop","version":"1.0.0","dependencies":{"client":"1.0.0"},"scripts":{"postinstall":"exit 1"}}'
        candidate = source.replace(b'"client":"1.0.0"', b'"client":"1.0.1"')
        start = source.rindex(b'1.0.0')
        original = {"package.json": source}
        before = [artifact("client", "1.0.0", {"codec": "^1.0.0"}), artifact("codec", "1.0.0", {})]
        after = [artifact("client", "1.0.1", {"codec": "^1.0.0"}), artifact("codec", "1.1.0", {})]
        lock_name = node.solver.LOCKS[tool]
        original[lock_name], version = node.solver.native_lock(tool, original, before)
        row = dict(name="package.json", sha256=node.sha(source), candidate_sha256=node.sha(candidate),
                   edits=[dict(byte_offset=start, before="1.0.0", after="1.0.1")])
        proposal = dict(kind="npm", tool=tool, research=node.sha(b"controlled lock test"),
                        expires=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                        files=[row], inputs={k: node.sha(v) for k, v in original.items()},
                        targets={"client": ["1.0.0", "1.0.1"], "codec": ["1.0.0", "1.1.0"]})
        job = dict(review=proposal, files={k: node.b64(v) for k, v in original.items()},
                   original=before, candidate=after)
        app = {"entry.cjs": b"throw Error('must never run')"}
        with approved(job) as (root, _, pin):
            tree = self.invoke(root, pin, "entry.cjs", app)
        self.assertNotIn("package-lock.json", tree)
        self.assertEqual(tree["package.json"], candidate)
        self.assertNotEqual(tree[lock_name], original[lock_name])
        self.assertIn(b'1.1.0', tree[lock_name])
        for name, pair in proposal["targets"].items():
            self.assertEqual(json.loads(tree["node_modules/" + name + "/package.json"])["version"], pair[1])
        job["files"][lock_name] = node.b64(original[lock_name] + b'\n')
        proposal["inputs"][lock_name] = node.sha(original[lock_name] + b'\n')
        with self.assertRaises(ValueError):
            node.solver.regenerate(node.encode(job))

    def test_pnpm(self):
        self.native_case("pnpm", ("pnpm.mjs", "pnpm.cjs"))

    def test_yarn(self):
        self.native_case("yarn", ("yarn.js",))

    def test_workspace(self):
        for pattern in ["packages/api", "packages/*", "apps/*"]:
            with self.subTest(pattern=pattern):
                self.workspace_case(pattern)

    def workspace_case(self, pattern):
        npm = shutil.which("npm")
        if not (sys.platform == "linux" and os.geteuid() and ctypes.util.find_library("seccomp")
                and npm and shutil.which("node") and (Path(npm).resolve().parents[1] / "node_modules/cacache").is_dir()
                and subprocess.check_output([npm, "--version"], timeout=5).startswith(b"11.")):
            self.skipTest("requires non-root Linux, libseccomp and standalone npm 11")
        original, _, before = node.approved("original")
        candidate, _, after = node.approved("candidate")
        for docs in (original, candidate):
            prefix = pattern.split("/")[0] + "/api"
            if prefix != "packages/api":
                docs[prefix+"/package.json"] = docs.pop("packages/api/package.json")
            meta = json.loads(docs["package.json"])
            meta["workspaces"] = [pattern]
            meta["scripts"] = {"postinstall": "exit 1"}
            docs["package.json"] = node.encode(meta)
        original["package-lock.json"] = node.solver.solve(original, before)[0]
        rows = []
        for name, data in candidate.items():
            start = original[name].index(b'"pricing":"') + len(b'"pricing":"')
            row = dict(name=name, sha256=node.sha(original[name]), candidate_sha256=node.sha(data))
            rows.append(dict(row, edits=[dict(row, byte_offset=start, before="1.0.0", after="1.0.1")]))
        proposal = dict(kind="npm", research=node.sha(b"controlled workspace test"),
                        expires=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                        files=rows, inputs={k: node.sha(v) for k, v in original.items()},
                        targets={"pricing": ["1.0.0", "1.0.1"], "scale": ["1.0.0", "1.1.0"]})
        job = dict(review=proposal, files={k: node.b64(v) for k, v in original.items()},
                   original=before, candidate=after)
        app = {prefix+"/index.cjs": b"throw Error('must never run')"}
        with approved(job) as (root, _, pin):
            tree = self.invoke(root, pin, prefix+"/index.cjs", app)
            self.assertEqual(tree["node_modules/api/index.cjs"], app[prefix+"/index.cjs"])
            self.assertEqual(tree[prefix+"/package.json"], candidate[prefix+"/package.json"])
            self.assertEqual(json.loads(tree["node_modules/scale/package.json"])["version"], "1.1.0")
            self.assertEqual(json.loads(tree["node_modules/pricing/package.json"])["version"], "1.0.1")


if __name__ == "__main__":
    unittest.main()
