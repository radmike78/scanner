import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from cli_provenance import verify_signature
from platform_image import APP, BOM, IMAGE, PROOF, make_image, statement


class PlatformImage(unittest.TestCase):
    def test_private_bundle(self):
        revision = "a" * 40
        files = {APP: b"test", "LICENSE": b"notice"}
        archive, manifest, identity = make_image(files, revision)
        self.assertEqual(make_image(dict(reversed(list(files.items()))), revision)[0], archive)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            config = json.load(tar.extractfile("blobs/" + identity.replace(":", "/")))
            self.assertEqual(config["config"]["User"], "65532:65532")
            self.assertEqual(json.load(tar.extractfile("index.json"))["manifests"][0]["digest"], manifest)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / APP).write_bytes(files[APP])
            (root / IMAGE).write_bytes(archive)
            (root / BOM).write_bytes(b"test")
            (root / PROOF).write_bytes(statement(root, revision))
            key, public = root / "test.key", root / "test.pub"

            def run(*args):
                subprocess.run(["openssl", *args], check=True, timeout=15, capture_output=True)

            run("genpkey", "-algorithm", "ED25519", "-out", key)
            run("pkey", "-in", key, "-pubout", "-out", public)
            run("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", root / PROOF,
                "-out", root / (PROOF + ".sig"))
            verify_signature(root, PROOF, public, statement(root, revision))
            for name in (IMAGE, BOM, APP):
                before = (root / name).read_bytes()
                (root / name).write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    verify_signature(root, PROOF, public, statement(root, revision))
                (root / name).write_bytes(before)
