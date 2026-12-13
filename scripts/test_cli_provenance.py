import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from cli_provenance import BOM, PROVENANCE, digest, statement, verify


class Statement(unittest.TestCase):
    def test_binding(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "krino"
            inventory = root / BOM
            evidence = root / PROVENANCE
            signature = root / (PROVENANCE + ".sig")
            key, public = root / "test.key", root / "test.pub"
            binary.write_bytes(b"test binary")
            inventory.write_bytes(b"test inventory")
            rev = "a" * 40
            evidence.write_bytes(statement(rev, digest(binary), digest(inventory)))
            doc = json.loads(evidence.read_bytes())
            self.assertEqual(doc["predicateType"], "https://slsa.dev/provenance/v1")
            self.assertEqual(doc["predicate"]["buildDefinition"]["externalParameters"]["revision"], rev)
            self.assertEqual(doc["subject"][1]["digest"]["sha256"], digest(inventory))

            def openssl(*args):
                subprocess.run(["openssl", *args], check=True, timeout=15, capture_output=True)

            openssl("genpkey", "-algorithm", "ED25519", "-out", key)
            openssl("pkey", "-in", key, "-pubout", "-out", public)
            openssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", evidence, "-out", signature)
            verify(root, rev, public)
            with self.assertRaises(ValueError):
                verify(root, "b" * 40, public)
            for path in (binary, inventory, evidence, signature):
                with self.subTest(artifact=path.name):
                    old = path.read_bytes()
                    path.write_bytes(bytes([old[0] ^ 1]) + old[1:])
                    with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                        verify(root, rev, public)
                    path.write_bytes(old)
            openssl("genpkey", "-algorithm", "ED25519", "-out", key)
            openssl("pkey", "-in", key, "-pubout", "-out", public)
            with self.assertRaises(subprocess.CalledProcessError):
                verify(root, rev, public)
