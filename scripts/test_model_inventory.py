"""Offline checks for observer inventory collection. No model loader is used."""
import datetime as dt
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("model_inventory", Path(__file__).resolve().parents[1] /
                                              "deploy/evaluation/model_inventory.py")
inv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inv)


class ArtifactObserver(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "models"
        self.root.mkdir(mode=0o700)
        self.plan = self.root.with_name("plan.json")
        self.model = self.root / "weights.gguf"
        self.model.write_bytes(b"fixture")
        self.model.chmod(0o600)
        now = dt.datetime.now(dt.timezone.utc)
        h = sha256(b"fixture").hexdigest()
        self.files = [dict(name="weights.gguf", role="model", sha256=h, bytes=7),
                      dict(name="vocab.json", role="tokenizer", sha256=sha256(b"{}").hexdigest(), bytes=2)]
        self.contract = dict(schema="krino.trial-plan/v1", basis="synthetic", model_sha256=h,
                             issued=(now - dt.timedelta(minutes=2)).isoformat(),
                             expires=(now + dt.timedelta(minutes=2)).isoformat(),
                             publisher=dict(name="weights.gguf", statement_sha256="1"*64, artifacts=self.files))

    def pin(self):
        data = json.dumps(self.contract).encode()
        self.plan.write_bytes(data)
        self.plan.chmod(0o600)
        return sha256(data).hexdigest()

    def test_only_authorized_files(self):
        pin = self.pin()
        (self.root / "private.txt").symlink_to(self.plan)
        found = inv.observe(self.root, self.plan, pin)
        self.assertEqual(found["plan_sha256"], pin)
        self.assertEqual(found["unlisted"], 1)
        self.assertEqual(found["files"], [dict(name="weights.gguf", sha256=sha256(b"fixture").hexdigest(), bytes=7)])
        self.assertNotIn("private", json.dumps(found))
        (self.root / "vocab.json").write_bytes(b"[]")
        (self.root / "vocab.json").chmod(0o600)
        self.assertEqual(inv.observe(self.root, self.plan, pin)["files"][1]["sha256"], sha256(b"[]").hexdigest())

    def test_plan_refusal(self):
        self.pin()
        with self.assertRaises(ValueError):
            inv.observe(self.root, self.plan, "0"*64)
        for field, bad in (("role","model"),("name","../other"),("name","Weights.gguf"),("name","x..y"),
                           ("name","vocab."),("sha256","0"*64),("bytes",inv.LIMIT),("bytes",True)):
            with self.subTest(field=field,bad=bad), patch.dict(self.files[1], {field:bad}), self.assertRaises(ValueError):
                inv.observe(self.root, self.plan, self.pin())
        self.contract["expires"] = self.contract["issued"]
        with self.assertRaises(ValueError):
            inv.observe(self.root, self.plan, self.pin())

    def test_boundaries(self):
        pin = self.pin()
        def refused():
            with self.assertRaises(ValueError):
                inv.observe(self.root, self.plan, pin)

        self.root.chmod(0o750)
        refused()
        self.root.chmod(0o700)
        self.model.chmod(0o660)
        refused()
        self.model.chmod(0o600)
        with patch.object(inv,"LIMIT",9):
            self.model.write_bytes(b"x"*10)
            refused()
        os.link(self.model,self.root.with_name("copy"))
        refused()
        self.model.unlink()
        self.model.symlink_to(self.plan)
        refused()
        self.model.unlink()
        os.mkfifo(self.model)
        refused()

    def test_mutation(self):
        pin = self.pin()
        before = inv.measure
        def changed(*args, **kwargs):
            result = before(*args, **kwargs)
            if not kwargs.get("read_plan"):
                self.model.write_bytes(b"replaced")
            return result
        with patch.object(inv, "measure", changed), self.assertRaises(ValueError):
            inv.observe(self.root, self.plan, pin)


if __name__ == "__main__":
    unittest.main()
