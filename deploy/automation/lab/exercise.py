"""One offline, disposable example. No target, package or playbook input."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import venv

import ansible_runner

ROOT = Path(__file__).resolve().parent
BEFORE = "2024.6.2"
AFTER = "2026.11.20"
PINS = {
    BEFORE: "ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56",
    AFTER: "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
}


def install(directory, target, release):
    directory.mkdir(mode=0o700)
    wheel = ROOT / "wheels" / ("certifi-" + release + "-py3-none-any.whl")
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != PINS[release]:
        raise ValueError("wheel mismatch")
    events = []
    diagnostics = []

    def observe(event):
        if event["event"].startswith("runner_on_") and event["event"] != "runner_on_start":
            data = event["event_data"]
            if event["event"] == "runner_on_failed":
                error = str(data.get("res", {})).lower()
                for label in ("permission denied", "no such file", "no module named", "read-only",
                              "externally-managed", "no space left", "not permitted", "failed to create",
                              "invalid requirement", "unsupported", "interpreter", "no matching distribution",
                              "not a supported wheel", "could not install", "failed to resolve", "venv"):
                    if label in error:
                        diagnostics.append(label)
            events.append((event["event"], data.get("host"), data.get("task"),
                           data.get("res", {}).get("changed")))
        return False

    result = ansible_runner.run(
        private_data_dir=str(directory), project_dir=str(ROOT / "project"), playbook="patch.yml",
        inventory={"all": {"hosts": {"rehearsal": {"ansible_connection": "local",
                   "ansible_python_interpreter": sys.executable}}}},
        extravars={"release": release, "target": str(target), "artifacts": str(ROOT / "wheels")},
        quiet=True, timeout=20, event_handler=observe,
        envvars={"ANSIBLE_LOCAL_TEMP": str(directory / "local"), "ANSIBLE_REMOTE_TEMP": str(directory / "remote"),
                 "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORKS": "1", "LC_ALL": "C.UTF-8"})
    if result.rc != 0 or result.status != "successful" or events != [
            ("runner_on_ok", "rehearsal", "Check the disposable interpreter", False),
            ("runner_on_ok", "rehearsal", "Install only the pinned local wheel", True)]:
        # The worker has no remote inventory or secrets. Only emit allowlisted
        # error categories, never event data, paths or raw stderr.
        log = result.stdout.read(16384).lower()
        hints = [k for k in ("permission denied", "traceback", "error", "read-only", "not found",
                 "unable to", "unhandled", "ansibleerror", "rpc server", "failed", "no such file",
                 "ansible_local_temp", "not permitted", "invalid", "fork", "multiprocessing",
                 "semlock", "shared memory", "/dev/shm", "unreachable", "attributeerror",
                 "callback", "temporary", "remote_tmp", "locale", "directory", "config file",
                 "inventory", "no module", "importerror", "role", "not accessible", "not executable",
                 "playbook", "unable to create", "not writable", "socket", "world writable") if k in log]
        print("Local role error", result.rc, len(events), diagnostics, hints, file=sys.stderr)
        raise RuntimeError("package transaction failed")


def exercise(request, fault):
    if os.geteuid() == 0 or sys.version_info[:2] != (3, 12):
        raise RuntimeError("requires unprivileged Python 3.12")
    with tempfile.TemporaryDirectory(prefix="krino-", dir="/tmp") as name:
        directory = Path(name)
        subject = directory / "subject"
        venv.EnvBuilder(with_pip=False, symlinks=True).create(subject)
        target = subject / "bin/python"
        config = subject / "client.json"
        original = b'{"ready":true}'
        config.write_bytes(original)
        result = {"request": request, "suite": hashlib.sha256((ROOT / "probe.py").read_bytes()).hexdigest(), "probes": [], "events": []}
        for phase, version in [("baseline", BEFORE), ("candidate", AFTER), ("recovery", BEFORE)]:
            start = time.monotonic_ns()
            install(directory / phase, target, version)
            result["events"].append({"phase": phase, "wheel": PINS[version],
                                     "duration_ns": time.monotonic_ns() - start})
            if fault and phase == "candidate":
                config.write_bytes(b'{"ready":false}')
            if phase == "recovery":
                config.write_bytes(original)
            p = subprocess.run([str(target), "-IB", str(ROOT / "probe.py")], check=True,
                               timeout=8, capture_output=True)
            result["probes"].append(json.loads(p.stdout))
        return result


if __name__ == "__main__":
    os.umask(0o077)
    data = json.loads(sys.stdin.buffer.read(512))
    if (set(data) != {"request", "fault"} or type(data["fault"]) is not bool
            or not isinstance(data["request"], str) or len(data["request"]) != 64):
        sys.exit(2)
    print(json.dumps(exercise(data["request"], data["fault"]), separators=(",", ":")))
