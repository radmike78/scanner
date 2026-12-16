"""Opt-in offline rejection checks inside an approved guest execution image.

No guest boot, signing credentials or authorization side effects.
"""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


class Inputs(unittest.TestCase):
    def test_approved_apt_snapshot(self):
        controller = runpy.run_path(str(Path(__file__).with_name("controller.py")))
        source = controller["INPUT"]
        data = json.loads((source / "catalog.json").read_bytes())
        self.assertIn(data["repository"], ("trixie-security", "noble-security"))
        ubuntu = data["repository"] == "noble-security"
        verify = controller["verify"]
        for altered in ("none", "target", "InRelease", "Packages.xz", "candidate.deb", "kernel"):
            with self.subTest(altered=altered), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                verify.__globals__["INPUT"] = root
                for name in ("InRelease", "Packages.xz", "kernel", "initrd", "candidate.deb", "disk.qcow2"):
                    if name == altered:
                        raw = (source / name).read_bytes()
                        if name == "InRelease":
                            raw = raw.replace(b"Origin: Ubuntu" if ubuntu else b"Origin: Debian", b"Origin: Other")
                            self.assertNotEqual(raw, (source / name).read_bytes())
                        else:
                            raw += b"wrong"
                        (root / name).write_bytes(raw)
                    else:
                        (root / name).symlink_to(source / name)
                catalog = dict(data)
                # Even a matching local pin cannot replace a vendor signature.
                if altered == "InRelease":
                    catalog["InRelease_sha256"] = hashlib.sha256(raw).hexdigest()
                body = json.dumps(catalog).encode()
                (root / "catalog.json").write_bytes(body)
                selector = {key: data[key] for key in ("repository", "target", "advisory", "reference", "fix_path", "disk_sha256")}
                selector.update(distribution="ubuntu-24.04" if ubuntu else "debian-13", profile="apt-guest/v1", catalog_sha256=hashlib.sha256(body).hexdigest())
                if altered == "target":
                    selector["target"] += "-other"
                plan = {key: data[key] for key in ("package_name", "installed_version", "candidate_version")}
                plan["selector"] = selector
                if altered == "none":
                    verify(plan, root)
                else:
                    with self.assertRaises(subprocess.CalledProcessError if altered == "InRelease" else ValueError):
                        verify(plan, root)


if __name__ == "__main__":
    unittest.main()
