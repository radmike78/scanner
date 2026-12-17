import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from review_grype import measure, review


def archive():
    header = tarfile.TarInfo("vulnerability.db")
    header.size = 512
    return header.tobuf() + b"a" * 512 + bytes(1024)


class Review(unittest.TestCase):
    def test_expansion(self):
        raw = archive()
        self.assertEqual(measure(io.BytesIO(raw), 2048), 2048)
        for data in (raw[:-1], raw + raw, raw[:-512] + b"x"*512):
            with self.assertRaises(ValueError):
                measure(io.BytesIO(data), 4096)
        with self.assertRaises(ValueError):
            measure(io.BytesIO(raw), 2047)

    @unittest.skipUnless(shutil.which("zstd") and shutil.which("timeout"), "Linux review tools")
    def test_compressed(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "db.zst"
            data = subprocess.check_output(["zstd", "-c"], input=archive())
            digest = hashlib.sha256(data).hexdigest()
            path.write_bytes(data)
            self.assertTrue(review(path, digest, len(data), 2048)["review_only"])
            for sha, cap in ((digest, len(data)-1), ("0"*64, len(data)), (digest, 250000001)):
                with self.assertRaises(ValueError):
                    review(path, sha, cap, 2048)
