"""Exercise checked private project imports without executing inputs."""
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"deploy/evaluation"))
import project_media as media


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ProjectMedia(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = Path(tmp.name)
        self.root = self.dest/"in"
        self.root.mkdir(mode=0o700)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.expiry = (dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=5)).isoformat()

    def write(self, name, data):
        f = self.root/name
        for d in reversed(f.relative_to(self.root).parents[:-1]):
            (self.root/d).mkdir(mode=0o700, exist_ok=True)
        f.write_bytes(data)
        f.chmod(0o600)
        return sha(data)

    def job(self, tool, **extras):
        review = dict(research="a"*64, expires=self.expiry, targets={"one": ["1", "2"]},
                      kind={"pip": "pypi", "Maven": "maven", "Gradle": "maven", "npm": "npm", "pnpm": "npm", "yarn": "npm"}[tool],
                      tool=tool)
        name = {"npm":"package-lock.json", "pnpm":"pnpm-lock.yaml", "yarn":"yarn.lock"}.get(tool, "manifest")
        review["inputs"] = {name: sha(b"data")}
        return self.write("job.json", json.dumps(dict(review=review, files={name: "ZGF0YQ=="}, **extras)).encode())

    def test_private_build(self):
        wheel = "example-1.0-py3-none-any.whl"
        pin = self.job("pip", pins={wheel: self.write("wheels/"+wheel, b"wheel")})
        build = dict(schema="krino.build/v1", nonce="a"*64, expires=self.expiry, job_sha256=pin,
                     source_sha256=self.write("source.tar", b"source"), entry="app.py",
                     runtime_sha256=self.write("runtime.tar", b"runtime"), base_manifest="sha256:"+"b"*64)
        self.write("unselected", b"omit")
        grant = self.write("build.json", json.dumps(build).encode())
        out = self.dest/"out.tar"
        media.stage(self.fd, pin, grant, out)
        with tarfile.open(out) as archive:
            self.assertEqual(set(archive.getnames()), {"job.json", "build.json", "wheels", "wheels/"+wheel,
                                                       "runtime.tar", "source.tar"})
            for item in archive:
                self.assertEqual((item.uid, item.gid, item.mode), (70, 70, 0o500 if item.isdir() else 0o400))
        build["original_manifest"] = build["base_manifest"]
        invalid = self.write("build.json", json.dumps(build).encode())
        with self.assertRaises(RuntimeError):
            media.stage(self.fd, pin, invalid, self.dest/"invalid.tar")
        build["original_manifest"] = "sha256:" + "d"*64
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)
        invalid = self.write("build.json", json.dumps(dict(build, expires=later.isoformat())).encode())
        with self.assertRaises(RuntimeError):
            media.stage(self.fd, pin, invalid, self.dest/"extended.tar")
        earlier = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=2)
        build["expires"] = earlier.isoformat()
        grant = self.write("build.json", json.dumps(build).encode())
        self.assertEqual(media.stage(self.fd, pin, grant, self.dest/"pinned.tar"), ("pip", earlier))
        self.write("source.tar", b"substitute")
        with self.assertRaises(RuntimeError):
            media.stage(self.fd, pin, grant, self.dest/"bad.tar")
        with self.assertRaises(RuntimeError):
            media.stage(self.fd, "0"*64, grant, self.dest/"job.tar")
        call = Mock()
        with self.assertRaises(RuntimeError):
            media.provision(call, lambda *_: {}, "test", out, pin, grant)
        call.assert_not_called()

    def test_build_identity_owns_destination(self):
        pin = "a"*64
        output = media.OUTPUT+"-"+pin
        for target, alternate in [(output, media.OUTPUT), (media.OUTPUT,output)]:
            def owned(kind, name):
                self.assertEqual((kind, name), ("volume", alternate))
                return {"Labels":{"io.krino.build":pin}}
            with self.assertRaisesRegex(RuntimeError, "already"):
                media.guard_output(owned, pin, target)
        media.guard_output(lambda *_: {"Labels":{"io.krino.build":"b"*64}},pin,output)
        with self.assertRaises(RuntimeError):
            media.guard_output(lambda *_: None, pin, media.OUTPUT+"-"+"b"*64)

    def test_java_and_npm(self):
        stem = "repository/example/domain/api/1.2.3/api-1.2.3."
        pins = [self.write(stem+kind, kind.encode()) for kind in ("pom", "jar")]
        j = self.job("Maven", approved={"example.domain:api:1.2.3": pins})
        self.assertEqual(media.stage(self.fd, j, None, self.dest/"java.tar")[0], "Maven")
        for raw in (b"external", b""):
            g = self.job("Gradle", approved={"example.domain:api:1.2.3": pins}, candidate_lock=base64.b64encode(raw).decode())
            if raw:
                self.assertEqual(media.stage(self.fd, g, None, self.dest/"gradle.tar")[0], "Gradle")
            else:
                with self.assertRaises(RuntimeError):
                    media.stage(self.fd, g, None, self.dest/"empty.tar")
        invalid = self.job("Maven", approved={"../other:api:1.2.3": pins})
        with self.assertRaises(RuntimeError):
            media.stage(self.fd, invalid, None, self.dest/"bad.tar")
        pkg = [base64.b64encode(b"\x1f\x8bdata").decode()]
        for tool in ("npm", "pnpm", "yarn"):
            n = self.job(tool, original=pkg, candidate=pkg)
            self.assertEqual(media.stage(self.fd, n, None, self.dest/(tool+".tar"))[0], tool)
        self.expiry = "2001-01-01T00:00:00Z"
        expired = self.job("npm", original=pkg, candidate=pkg)
        with self.assertRaises(RuntimeError):
            media.stage(self.fd, expired, None, self.dest/"old.tar")
