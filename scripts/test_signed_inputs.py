"""Real signatures and native media staging with controlled inputs, no network."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

import audit_smoke

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"deploy/evaluation"))
import delivery


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sign(root, directory, name):
    key = root/"test-key"
    public = directory/"signer.der"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public], check=True)
    statement = directory/(name+".json")
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", statement,
                    "-out", directory/(name+".sig")], check=True)
    return ["--manifest-pin", sha(statement.read_bytes()), "--signer-pin", sha(public.read_bytes())]


class Inputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.media = self.root/"media"
        source = self.root/"source"
        source.mkdir(mode=0o700)
        pin = audit_smoke.stage(source)
        media = self.root/"scanner.tar"
        wheel = "example-1.0-py3-none-any.whl"
        (source/"wheels").mkdir(mode=0o700)
        (source/"wheels"/wheel).write_bytes(b"example")
        review = dict(research="a"*64, expires=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=15)).isoformat(),
                      targets={"example": ["1", "2"]}, kind="pypi", tool="pip", inputs={"manifest": sha(b"data")})
        doc = json.dumps(dict(review=review, files={"manifest": "ZGF0YQ=="}, pins={wheel:sha(b"example")})).encode()
        (source/"job.json").write_bytes(doc)
        (source/"secret").write_bytes(b"never package this")
        for f in source.rglob("*"):
            if f.is_file():
                f.chmod(0o600)
        fp = delivery.scanner_media.stage(source, pin, media)[0]
        opts = [str(self.media), "--recipient", "site", "--audit-pin", pin, "--media-pin", fp,
                "--project-pin", sha(doc)]
        self.revision = "a"*40
        delivery.main(["export", *opts, "--scanner-dir", str(source), "--project-dir", str(source)], self.revision)
        self.opts = opts + sign(self.root, self.media, "inputs")

    def test_transfer(self):
        self.assertFalse(list(self.media.rglob("secret")))
        self.assertFalse((self.media/"scanner"/"job.json").exists())
        self.assertFalse((self.media/"project"/"policy.json").exists())
        delivery.main(["verify", *self.opts], self.revision)
        def owned(kind, name):
            if kind == "volume" and name == "audit":
                return {"Driver":"local"}
        pod = Mock()
        with self.assertRaisesRegex(RuntimeError, "No automatic"):
            delivery.main(["install", *self.opts], self.revision,
                          lambda: {"store":{"graphRoot":str(self.root)}}, owned, pod, "audit", "label")
        pod.assert_not_called()

    def test_rejection(self):
        hooks = Mock()
        for rev, args in (("b"*40, self.opts), (self.revision, [*self.opts, "--recipient", "other"]),
                          (self.revision, [*self.opts, "--media-pin", "0"*64])):
            with self.assertRaises(RuntimeError):
                delivery.main(["install", *args], rev, hooks)
        (self.media/"project"/"wheels"/"example-1.0-py3-none-any.whl").write_bytes(b"other")
        with self.assertRaises(RuntimeError):
            delivery.main(["install", *self.opts], self.revision, hooks)
        (self.media/"inputs.sig").write_bytes(bytes(64))
        with self.assertRaisesRegex(RuntimeError, "signature"):
            delivery.main(["verify", *self.opts], self.revision)
        hooks.assert_not_called()
