"""Launcher boundary tests. These do not establish desktop platform support."""
import importlib.util
from pathlib import Path
import subprocess
import unittest

path = Path(__file__).resolve().parents[1] / "deploy/evaluation/machine.py"
spec = importlib.util.spec_from_file_location("machine", path)
machine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(machine)


class Machine(unittest.TestCase):
    def test_command(self):
        sha = "e" * 40
        for action in machine.ACTIONS:
            cmd = machine.command(sha, action, 8181, True)
            subprocess.run(["sh", "-n"], input=cmd, text=True, check=True)
            self.assertIn("checkout -q --detach " + sha, cmd)
            self.assertIn("KRINO_MACHINE_QUIET=1", cmd)
        for args in [(sha, "stop; echo", 8080), (sha + " ", "start", 8080),
                     (sha, "start", "80"), (sha, "reset", 8080), (sha, "uninstall", 8080)]:
            with self.assertRaises(ValueError):
                machine.command(*args, False)

    def test_inspect(self):
        vm = dict(Name=machine.VM, State="running", Rootful=False)
        machine.check_machine([vm])
        for override in [dict(Rootful=True), dict(Rootful=None), dict(State="stopped"), dict(Name="remote")]:
            with self.assertRaises(RuntimeError):
                machine.check_machine([vm | override])

    def test_forwarding(self):
        for platform, local, wildcard in [
                ("darwin", "p11\nn127.0.0.1:8080", "n*:8080"),
                ("win32", "  TCP  127.0.0.1:8080  0.0.0.0:0 LISTENING", " TCP  [::]:8080 [::]:0 LISTENING")]:
            self.assertTrue(machine.loopback_only(platform, local, 8080))
            self.assertFalse(machine.loopback_only(platform, local, 8181))
            self.assertFalse(machine.loopback_only(platform, local + "\n" + wildcard, 8080))
            self.assertFalse(machine.loopback_only(platform, "", 8080))
