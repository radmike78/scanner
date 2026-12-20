"""EL9 decision tests with synthetic inputs. No package manager or installation."""
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import linux_resolve as el


def encode(data):
    return json.dumps(data, sort_keys=True).encode()


def scope():
    return {"schema": "krino.el9-resolution/v1", "tenant": "demo", "platform": "linux/amd64",
            "family": "ubi9", "baseline": "sha256:" + "a"*64,
            "issued": "2026-01-01T00:00:00Z", "expires": "2026-01-01T10:00:00Z",
            "advisories": {"sample-libs": "RHSA-2026:0001"},
            "hashes": {name: el.sha(name.encode()) for name in
                       ["review.json", "Containerfile", "vendor.asc", "rpmdb.sqlite", "updateinfo.xml", "0.rpm"]}}


def example():
    head = "FROM registry.example/ubi9/minimal@sha256:" + "a"*64
    old, new = "1:1.2-4.el9", "1:1.2-5.el9"
    raw = (head + "\nRUN microdnf install -y sample-libs-" + old + " other-1.0-1.el9\nUSER 1001\n").encode()
    fields = {"name": "Containerfile", "sha256": el.sha(raw),
              "candidate_sha256": el.sha(raw.replace(old.encode(), new.encode()))}
    edit = dict(fields, byte_offset=raw.index(old.encode()), before=old, after=new)
    return {"kind": "linux", "tool": "microdnf", "holds": [el.HOLD],
            "inputs": {"Containerfile": el.sha(raw)}, "targets": {"sample-libs": [old, new]},
            "files": [dict(fields, edits=[edit])]}, raw


class EL9Resolution(unittest.TestCase):
    def test_scope(self):
        now = datetime(2026, 1, 1, 5, tzinfo=timezone.utc)
        job = scope()
        data = encode(job)
        self.assertEqual(el.permit(data, el.sha(data), now), job)
        with self.assertRaises(ValueError):
            el.permit(data, el.sha(data + b" "), now)
        for change in [{"family": "rocky9"}, {"platform": "linux/arm64"}, {"unknown": True},
                       {"expires": "2026-01-01T05:00:00Z"}, {"issued": "2026-01-01T06:00:00Z"},
                       {"hashes": dict(job["hashes"], extra="b"*64)}, {"advisories": {"../etc": "RHSA-2026:0001"}}]:
            raw = encode(dict(job, **change))
            with self.assertRaises(ValueError):
                el.permit(raw, el.sha(raw), now)
        with self.assertRaises(ValueError):
            el.decode(b'{"hashes":{},"hashes":{}}')

    def test_recipe(self):
        review, recipe = example()
        targets, direct = el.pins(review, recipe, scope()["advisories"])
        self.assertEqual(targets, review["targets"])
        self.assertEqual(direct["other"], "1.0-1.el9")
        for change in [{"holds": []}, {"holds": [el.HOLD, "conflict"]}, {"tool": "dnf"},
                       {"targets": {"sample-libs": ["1:1.2-4.el9", "1:1.2-6.el9"]}}]:
            with self.assertRaises(ValueError):
                el.pins(dict(review, **change), recipe, scope()["advisories"])
        with self.assertRaises(ValueError):
            el.pins(review, recipe + b"\n", scope()["advisories"])
        review["files"][0]["edits"][0]["byte_offset"] += 1
        with self.assertRaises(ValueError):
            el.pins(review, recipe, scope()["advisories"])

    def test_vendor_evidence(self):
        digest = scope()["hashes"]["0.rpm"]
        body = f"""<updates><update type="security"><id>RHSA-2026:0001</id>
        <pkglist><collection><package name="sample-libs" epoch="1" version="1.2"
        release="5.el9" arch="x86_64" src="sample-1.2-5.el9.src.rpm">
        <sum type="sha256">{digest}</sum></package></collection></pkglist></update></updates>"""
        targets = example()[0]["targets"]
        self.assertEqual(el.notices(body.encode(), scope(), targets)["sample-libs"],
                         ("x86_64", "sample-1.2-5.el9.src.rpm"))
        for old, new in [("security", "bugfix"), ("x86_64", "aarch64"), ("0001", "0002"),
                         ("5.el9", "4.el9"), (digest, "b"*64), ("<updates>", "<!DOCTYPE x><updates>")]:
            with self.assertRaises(ValueError):
                el.notices(body.replace(old, new).encode(), scope(), targets)

    def test_solver_drift(self):
        old = SimpleNamespace(name="test", version="1", release="1.el9", epoch=0, arch="noarch",
                              sourcerpm="test-1-1.el9.src.rpm")
        new = SimpleNamespace(**dict(vars(old), release="2.el9", sourcerpm="test-1-2.el9.src.rpm"))
        el.verify_transaction(SimpleNamespace(install_set=[new], remove_set=[old]), [old], [new])
        for add, drop in [([old], [new]), ([new, new], [old]), ([new], [old, old]), ([new], [])]:
            with self.assertRaises(ValueError):
                el.verify_transaction(SimpleNamespace(install_set=add, remove_set=drop), [old], [new])

    def test_keyring_and_signatures(self):
        path = "/input/0.rpm"
        scratch = Path("/tmp/private-example")
        with patch.object(el.subprocess, "run") as command:
            command.return_value.stdout = b"/input/0.rpm: digests signatures OK\n"
            el.signature_check(scratch, [path])
            self.assertEqual(command.call_count, 3)
            for invocation in command.call_args_list:
                self.assertEqual(invocation.args[0][1:3], ["--dbpath", str(scratch / "keys")])
                self.assertTrue(invocation.kwargs["check"])
            self.assertEqual(command.call_args.args[0][-2:], ["--checksig", path])
            for output in [b"/input/0.rpm: digests OK", b"/input/0.rpm: NOT OK",
                           b"/input/1.rpm: digests signatures OK"]:
                command.return_value.stdout = output
                with self.assertRaises(ValueError):
                    el.signature_check(scratch, [path])

    def test_read_only_inputs(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(el.os, "fstatvfs") as mount:
            src = Path(tmp) / "sample"
            data = b"package bytes"
            src.write_bytes(data)
            mount.return_value.f_flag = 0
            with self.assertRaises(ValueError):
                el.checked(src, el.sha(data), 64)
            mount.return_value.f_flag = el.os.ST_RDONLY
            self.assertEqual(el.checked(src, el.sha(data), 64), len(data))
            self.assertEqual(el.checked(src, el.sha(data), 64, keep=True), data)
            for digest, max_bytes in [(el.sha(data+b" "), 64), (el.sha(data), 1)]:
                with self.assertRaises(ValueError):
                    el.checked(src, digest, max_bytes)

    def test_input_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "sample"
            src.write_bytes(b"test")
            other = Path(tmp) / "other"
            other.symlink_to(src)
            with self.assertRaises(OSError):
                el.checked(other, el.sha(b"test"), 64)
        result = subprocess.run([sys.executable, "-IB", el.__file__, "a"*64], input=b"{}",
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
        self.assertIn(b"resolution held", result.stderr)


if __name__ == "__main__":
    unittest.main()
