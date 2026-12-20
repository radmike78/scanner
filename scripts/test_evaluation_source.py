"""Recreate a single trusted revision without shipping a prior deleted file."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import evaluation_source


class Snapshot(unittest.TestCase):
    def test_source_only(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "source"
            copy = Path(folder) / "copy"
            output = Path(folder) / "checkout.pack"
            cwd = Path.cwd()
            try:
                def git(*args, **options):
                    return subprocess.check_output(["git", *args], **options).strip()
                for path in [src, copy]:
                    git("init", "--quiet", "--template=", "-b", "evaluation", str(path))
                os.chdir(src)
                f = src / "README"
                for text in ["old contents", "approved"]:
                    f.write_text(text)
                    git("add", "README")
                    git("-c", "user.name=Example", "-c", "user.email=build@example.invalid",
                        "-c", "commit.gpgsign=false", "commit", "-q", "-m", text)
                approved = git("rev-parse", "HEAD")
                evaluation_source.snapshot(output)
                with self.assertRaises(FileExistsError):
                    evaluation_source.snapshot(output)
                f.write_text("dirty")
                with self.assertRaises(ValueError):
                    evaluation_source.snapshot(Path(folder) / "dirty")
                os.chdir(copy)
                git("index-pack", "--stdin", input=output.read_bytes())
                Path(".git/shallow").write_bytes(approved+b"\n")
                git("checkout", "--quiet", "--detach", approved)
                self.assertEqual(Path("README").read_text(), "approved")
                self.assertEqual(git("rev-list", "--all", "HEAD"), approved)
                self.assertEqual(git("cat-file", "--batch-all-objects", "--batch-check=%(objecttype)").splitlines().count(b"blob"), 1)
                git("fsck", "--full", "--strict")
            finally:
                os.chdir(cwd)
