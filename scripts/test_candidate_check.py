"""Boundary and outcome tests. No supplied application code runs here."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import candidate_check as check


class Check(unittest.TestCase):
    def test_original_failure_and_restart(self):
        q = {"original": "A", "candidate": "B", "original_stdout": "x", "candidate_stdout": "y"}
        for results, expected, order in (
            (["failed"], "blocked", "A"),
            (["matched", "timeout", "matched"], "quarantined", "ABA"),
            (["matched", "matched", "failed", "matched"], "quarantined", "ABBA"),
            (["matched"] * 3 + ["mismatch"], "quarantined", "ABBA"),
            (["matched"] * 4, "held", "ABBA"),
        ):
            with patch.object(check, "execute", side_effect=results):
                state, events = check.trial(q, q)
            self.assertEqual(state, expected)
            self.assertEqual("".join(e["manifest"] for e in events), order)

    def test_bounded_pipe(self):
        with tempfile.TemporaryFile() as fd:
            for code, expected in (("print('ok')", "matched"), ("pass", "mismatch"),
                                   ("print('x'*4097)", "overflow"), ("exit(2)", "failed")):
                self.assertEqual(check.observe([sys.executable, "-I", "-c", code],
                                               check.sha(b"ok\n"), fd.fileno()), expected)

    def test_unsafe_archive(self):
        for name, kind in (("../file", tarfile.REGTYPE), ("/etc/passwd", tarfile.REGTYPE),
                           ("app/.wh.data", tarfile.REGTYPE), ("app/file", tarfile.SYMTYPE),
                           ("app/file", tarfile.LNKTYPE), ("app/file", tarfile.FIFOTYPE)):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as out:
                item = tarfile.TarInfo(name)
                item.type = kind
                out.addfile(item)
            with self.assertRaises(ValueError):
                check.unpack(stream.getvalue(), 8)

    def test_scope(self):
        pin = "a"*64
        q = dict(schema="krino.transaction/v1", receipt_sha256=check.sha(b"receipt"),
                 original="sha256:"+"b"*64, candidate="sha256:"+"c"*64, original_stdout="d"*64,
                 candidate_stdout="e"*64, expires=102, nonce="f"*64)
        record = dict(state="held", example="build", events=[dict(actor=k*64) for k in "bca"],
                      ticket="t", project=dict(job_sha256="job"), build=dict(job_sha256="job"),
                      build_sha256="build", output=dict(ticket="t", build_sha256="build", manifest=q["candidate"]))
        with patch.object(check, "verify", return_value=record):
            raw = json.dumps(q).encode()
            self.assertEqual(check.authorize(raw, check.sha(raw), b"receipt", pin, 100), (q, record))
            record["build"]["original_manifest"] = q["original"]
            self.assertEqual(check.authorize(raw, check.sha(raw), b"receipt", pin, 100), (q, record))
            for data, approved, time in ((dict(q, original="sha256:"+"d"*64), None, 100), (q, "1"*64, 100), (q, None, 102),
                                         (dict(q, candidate=q["original"]), None, 100),
                                         (dict(q, script="command"), None, 100)):
                blob = json.dumps(data).encode()
                with self.assertRaises(ValueError):
                    check.authorize(blob, approved or check.sha(blob), b"receipt", pin, time)

    def test_signed_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"proof"
            pin = check.sign({"schema": "krino.exercise/v1", "tenant": "local"}, path)
            self.assertEqual(check.verify(path.read_bytes(), pin)["tenant"], "local")
            tampered = json.loads(path.read_bytes())
            tampered["payload"] = "e30="
            with self.assertRaises(subprocess.CalledProcessError):
                check.verify(json.dumps(tampered).encode(), pin)
