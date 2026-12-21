"""Package metadata fixtures only. No maintainer scripts, network or installation."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

import apt_resolve as apt


def example():
    old, new = "1:1.0-1", "1:2.0-1"
    recipe = ("FROM registry.example/debian@sha256:" + "a"*64 + "\n" + apt.PREFIX +
              "demo-library=" + old + " helper-data=1.0-1\nUSER 1000\n").encode()
    change = {"name": "Containerfile", "sha256": apt.sha(recipe),
              "candidate_sha256": apt.sha(recipe.replace(old.encode(), new.encode()))}
    edit = dict(change, byte_offset=recipe.index(old.encode()), before=old, after=new)
    review = {"kind": "linux", "tool": "apt", "inputs": {"Containerfile": apt.sha(recipe)},
              "holds": [apt.HOLD], "targets": {"demo-library": [old, new]},
              "files": [dict(change, edits=[edit])]}
    job = {"schema": "krino.apt-resolution/v1", "tenant": "lab", "platform": "linux/amd64",
           "family": "debian", "release": "13", "baseline": "sha256:" + "b"*64,
           "issued": "2026-01-01T00:00:00Z", "expires": "2026-01-01T12:00:00Z",
           "advisories": {"demo-library": "DSA-1234-1"},
           "hashes": {name: apt.sha(name.encode()) for name in
                      ["review.json", "Containerfile", "status", "0.deb"]}}
    return job, review, recipe


class APTResolution(unittest.TestCase):
    def test_scope(self):
        now = datetime(2026, 1, 1, 5, tzinfo=timezone.utc)
        job, _, _ = example()
        raw = json.dumps(job).encode()
        self.assertEqual(apt.permit(raw, apt.sha(raw), now), job)
        with self.assertRaises(ValueError):
            apt.permit(raw, apt.sha(raw + b" "), now)
        for change in [{"release": "unstable"}, {"family": "ubuntu"}, {"unknown": True},
                       {"expires": "2026-01-01T05:00:00Z"}, {"platform": "linux/arm64"},
                       {"hashes": dict(job["hashes"], extra="a"*64)},
                       {"advisories": {"../demo-library": "DSA-1234-1"}},
                       {"advisories": {"demo-library": "USN-1234-1"}}]:
            raw = json.dumps(dict(job, **change)).encode()
            with self.assertRaises(ValueError):
                apt.permit(raw, apt.sha(raw), now)
        job.update(family="ubuntu", release="24.04", advisories={"demo-library": "USN-1234-1"})
        raw = json.dumps(job).encode()
        self.assertEqual(apt.permit(raw, apt.sha(raw), now), job)

    def test_unapproved_job(self):
        result = subprocess.run([sys.executable, "-IB", apt.__file__, "a"*64], input=b"{}",
                                capture_output=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
        self.assertIn(b"resolution held", result.stderr)

    def test_review(self):
        job, review, recipe = example()
        self.assertEqual(apt.pins(review, recipe, job["advisories"]),
                         {"demo-library": "1:1.0-1", "helper-data": "1.0-1"})
        for change in [{"tool": "dnf"}, {"holds": []}, {"inputs": {}},
                       {"targets": {"demo-library": ["1:1.0-1", "1:3.0-1"]}}]:
            with self.assertRaises(ValueError):
                apt.pins(dict(review, **change), recipe, job["advisories"])
        review["files"][0]["edits"][0]["byte_offset"] += 1
        with self.assertRaises(ValueError):
            apt.pins(review, recipe, job["advisories"])

    @unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64" and
                         os.geteuid() != 0 and all(Path("/usr/bin", name).is_file() for name in
                         ("apt-get", "dpkg-deb", "dpkg", "dpkg-query")), "requires non-root APT worker")
    def test_offline_apt(self):
        # Confine the native tools in a separate process so seccomp cannot
        # affect the caller's other tests.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            status = root / "status"
            status.write_text("".join(
                f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
                "Status: install ok installed\nDescription: Test\nMaintainer: Test <test@example.invalid>\n\n"
                for name, version, arch in (("demo-library", "1:1.0-1", "amd64"),
                                            ("helper-data", "1.0-1", "all"))))
            original = status.read_bytes()
            control = root / "sample/DEBIAN"
            control.mkdir(parents=True)
            control.chmod(0o755)

            def check(depends, version="1:2.0-1", arch="amd64"):
                (control / "control").write_text(
                    f"Package: demo-library\nVersion: {version}\nArchitecture: {arch}\nDepends: {depends}\n"
                    "Description: Test\nMaintainer: Test <test@example.invalid>\n")
                subprocess.run(["/usr/bin/dpkg-deb", "--build", "--root-owner-group", "sample", "0.deb"],
                               check=True, cwd=root, stdout=subprocess.DEVNULL, timeout=10)
                result = subprocess.run([sys.executable, "-IB", "-c", """
import sys, tempfile
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import apt_resolve as apt
apt.private_worker(apt.require)
with tempfile.TemporaryDirectory() as work:
    _, arches, digest = apt.simulate(Path(work), Path(sys.argv[2]),
        {"demo-library":"1:1.0-1","helper-data":"1.0-1"}, {"demo-library":["1:1.0-1","1:2.0-1"]})
    print(arches["demo-library"],digest)
""", str(Path(apt.__file__).parent), str(root)], capture_output=True, timeout=40)
                self.assertEqual(status.read_bytes(), original)
                return result

            result = check("helper-data (= 1.0-1)")
            self.assertEqual(result.returncode, 0, result.stderr)
            fingerprint = apt.sha(b"demo-library\t1:1.0-1\tamd64\nhelper-data\t1.0-1\tall\n")
            self.assertEqual(result.stdout, f"amd64 {fingerprint}\n".encode())
            for bad in (check("helper-data (>= 2.0)"), check("helper-data", arch="all"),
                        check("helper-data", version="2:2.0-1")):
                self.assertNotEqual(bad.returncode, 0)
                self.assertFalse(bad.stdout)


if __name__ == "__main__":
    unittest.main()
