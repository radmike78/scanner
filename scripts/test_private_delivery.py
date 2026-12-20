"""Private delivery invariants. Disposable test keys and inert payloads only."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import private_bundle as bundle


@unittest.skipIf(os.geteuid() == 0, "private installation requires an unprivileged account")
class Delivery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name).resolve()
        self.source, self.outgoing, self.incoming = (self.top / name for name in ("build", "out", "in"))
        for root in (self.source, self.outgoing, self.incoming):
            root.mkdir(mode=0o700)
        self.rev = "1"*40
        self.name = "delivery-" + self.rev
        self.media = self.outgoing / self.name
        self.key = self.top / "pub"
        self.private = self.top / "test"
        self.openssl("genpkey", "-algorithm", "Ed25519", "-out", self.private)
        self.openssl("pkey", "-in", self.private, "-pubout", "-out", self.key)
        self.key.chmod(0o400)
        self.make_fixture()
        self.pin = bundle.cli.digest(self.source / bundle.INSTALLER)
        # Keep low-disk workstations in the negative test matrix. Full builds
        # exercise the real capacity guard in test_private_bundle.sh.
        capacity = patch.object(shutil, "disk_usage", return_value=shutil.disk_usage(self.top)._replace(free=1 << 30))
        self.space = capacity.start()
        self.addCleanup(capacity.stop)

    def openssl(self, *args):
        subprocess.run(["openssl", *args], check=True, timeout=10, capture_output=True)

    def make_fixture(self):
        fixture = self.top / "mock"
        fixture.mkdir(mode=0o700)
        # The installer would fail if the transfer attempted to execute it.
        for name in ("krino", bundle.cli.BOM, bundle.platform.BOM, bundle.platform.APP, bundle.platform.IMAGE,
                     bundle.INSTALLER, "README.txt", "LICENSE", "prerequisites.json", "scripts/acceptance.py",
                     "scripts/gosec-reviewed.json", "deploy/platform/Chart.yaml",
                     *("docs/" + item + ".md" for item in bundle.GUIDES)):
            file = fixture / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(b"raise RuntimeError()")
        shutil.copyfile(fixture / bundle.INSTALLER, self.source / bundle.INSTALLER)
        (fixture / bundle.cli.PROVENANCE).write_bytes(bundle.cli.statement(
            self.rev, bundle.cli.digest(fixture / "krino"), bundle.cli.digest(fixture / bundle.cli.BOM)))
        (fixture / bundle.platform.PROOF).write_bytes(bundle.platform.statement(fixture, self.rev))
        sums = ""
        with zipfile.ZipFile(self.source / bundle.ARCHIVE, "x") as z:
            def write(name, data):
                item = zipfile.ZipInfo(name)
                item.external_attr = (0o100500 if name in ("krino", bundle.platform.APP) else 0o100400) << 16
                z.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED)
            for f in sorted(fixture.rglob("*")):
                if f.is_file():
                    name = f.relative_to(fixture).as_posix()
                    sums += f"{bundle.cli.digest(f)}  {name}\n"
                    write(name, f.read_bytes())
            write("SHA256SUMS", sums.encode())
        proof = self.source / bundle.PROOF
        proof.write_bytes(bundle.statement(self.source, self.rev))
        self.openssl("pkeyutl", "-sign", "-inkey", self.private, "-rawin", "-in", proof,
                     "-out", self.source / (bundle.PROOF + ".sig"))
        for f in self.source.iterdir():
            f.chmod(0o600)

    def export(self):
        bundle.transfer("export", self.source, self.rev, self.key, self.outgoing, self.pin)

    def receive(self):
        bundle.transfer("import", self.media, self.rev, self.key, self.incoming, self.pin)

    def test_export_import(self):
        (self.source / "do-not-copy").write_text("operator notes")
        self.export()
        self.receive()
        accepted = self.incoming / self.name
        self.assertEqual(set(p.name for p in accepted.iterdir()), set(bundle.DELIVERY_FILES) | {bundle.DELIVERY})
        record = json.loads((accepted / bundle.DELIVERY).read_bytes())
        for f in accepted.iterdir():
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o400)
            self.assertEqual(f.read_bytes(), (self.media / f.name).read_bytes())
            if f.name in bundle.DELIVERY_FILES:
                self.assertEqual(record["files"][f.name]["sha256"], hashlib.sha256(f.read_bytes()).hexdigest())
        self.assertFalse((self.incoming / "current").exists())
        with self.assertRaises(ValueError):
            self.receive()

    def test_mismatched_pins_and_links(self):
        with self.assertRaises(ValueError):
            bundle.transfer("export", self.source, "2"*40, self.key, self.outgoing, self.pin)
        with self.assertRaises(ValueError):
            bundle.transfer("export", self.source, self.rev, self.key, self.outgoing, "3"*64)
        installer = self.source / bundle.INSTALLER
        installer.write_bytes(b"other")
        self.pin = bundle.cli.digest(installer)
        with self.assertRaises(ValueError):
            self.export()
        installer.unlink()
        installer.symlink_to(self.key)
        with self.assertRaises(OSError):
            self.export()
        self.assertEqual(list(self.outgoing.iterdir()), [])

    def test_transfer_corruption(self):
        self.export()
        extra = self.media / "unlisted"
        extra.touch()
        with self.assertRaises(ValueError):
            self.receive()
        extra.unlink()
        for f in self.media.iterdir():
            raw = f.read_bytes()
            f.chmod(0o600)
            # A random signature can already begin with any fixed sentinel.
            self.assertTrue(raw, f.name)
            f.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            self.assertNotEqual(f.read_bytes(), raw, f.name)
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                self.receive()
            self.assertEqual(list(self.incoming.iterdir()), [])
            f.write_bytes(raw)

    def test_space_and_lock(self):
        fd = os.open(self.outgoing, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.export()
        finally:
            os.close(fd)
        self.space.return_value = self.space.return_value._replace(free=(1 << 30)-1)
        with self.assertRaises(ValueError):
            self.export()
        self.assertEqual(list(self.outgoing.iterdir()), [])
