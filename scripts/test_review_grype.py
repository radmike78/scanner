import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from review_grype import capacity, measure, review


def archive():
    header = tarfile.TarInfo("vulnerability.db")
    header.size = 512
    db = bytearray(512)
    db[:20] = b"SQLite format 3\0\x02\x00\x01\x01"
    db[31] = 1
    return header.tobuf() + db + bytes(1024)


class Review(unittest.TestCase):
    def test_capacity_does_not_authorize(self):
        small = capacity(230_000_000, 2 << 30)
        self.assertEqual(small["size_blocks"], [])
        self.assertFalse(small["activation"])
        self.assertIsNone(small["with_active_and_rollback_bytes"])
        actual = capacity(242295689, 3216769024, 2924519424)
        self.assertEqual(len(actual["size_blocks"]), 4)
        self.assertEqual(actual["with_active_and_rollback_bytes"], 12767168274)
        self.assertFalse(actual["activation"])
        with self.assertRaises(ValueError):
            capacity(1, 1, -1)

    def test_database_shape(self):
        for offset in (0, 16, 18, 27, 31, 92):
            raw = bytearray(archive())
            raw[512 + offset] ^= 1
            with self.assertRaises(ValueError):
                measure(io.BytesIO(raw), 2048)
        with self.assertRaises(ValueError):
            measure(io.BytesIO(archive()[:512] + b"a"*512 + bytes(1024)), 2048)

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
            result = review(path, digest, len(data), 2048)
            self.assertTrue(result["review_only"])
            self.assertEqual(result["database_bytes"], 512)
            self.assertEqual(result["database_sha256"], hashlib.sha256(archive()[512:1024]).hexdigest())
            for sha, cap in ((digest, len(data)-1), ("0"*64, len(data)), (digest, 250000001)):
                with self.assertRaises(ValueError):
                    review(path, sha, cap, 2048)
