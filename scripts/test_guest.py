"""Offline policy tests. VM, archive trust and playbook acceptance are separate."""
import datetime as dt
import hashlib
import lzma
from pathlib import Path
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[1] / "deploy/automation/guest"
controller = runpy.run_path(str(ROOT / "controller.py"))
guest = runpy.run_path(str(ROOT / "guest.py"))


class GuestPolicy(unittest.TestCase):
    def test_transaction(self):
        check = guest["verify_changes"]
        valid = "Inst demo [1] (2 local)\nConf demo (2 local)"
        check(valid, "demo")
        for extra in ("Remv other", "Inst dependency", "Conf dependency", "Purg unrelated", "Inst demo"):
            with self.assertRaises(ValueError):
                check(valid + "\n" + extra, "demo")
        with self.assertRaises(ValueError):
            check(valid, "wrong")

    def test_runner_events(self):
        events = [(ev, phase, "lab") for phase in ("apply", "postflight", "recovery")
                  for ev in ("runner_on_start", "runner_on_ok")]
        valid = controller["ordered"]
        self.assertTrue(valid(events))
        for bad in (events[:-1], events[1:], events * 2, events[::-1],
                    events[:-1] + [("runner_on_failed", "recovery", "lab")]):
            self.assertFalse(valid(bad))

    def test_signed_index_constraints(self):
        parse = controller["parse_index"]
        pkg = lzma.compress(b"Package: demo\nVersion: 2\nArchitecture: amd64\nSize: 42\nSHA256: abc\n\n")
        release = ("Origin: Debian\nLabel: Debian-Security\nCodename: trixie-security\nVersion: 13\n"
                   "Date: Wed, 16 Dec 2026 13:51:39 UTC\nValid-Until: Wed, 23 Dec 2026 13:51:39 UTC\n"
                   f"SHA256:\n {hashlib.sha256(pkg).hexdigest()} {len(pkg)} main/binary-amd64/Packages.xz\n")
        plan = {"package_name": "demo", "candidate_version": "2"}
        now = dt.datetime(2026, 12, 17, tzinfo=dt.UTC)
        self.assertEqual(parse(release, pkg, plan, now), ("abc", 42))
        for args in [(release, pkg, plan, now + dt.timedelta(days=7)),
                     (release, pkg, plan, now - dt.timedelta(days=1)),
                     (release.replace("trixie", "bookworm"), pkg, plan, now),
                     (release, pkg, dict(plan, candidate_version="3"), now),
                     (release, pkg + b"x", plan, now)]:
            with self.assertRaises(ValueError):
                parse(*args)
