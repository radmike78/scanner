"""Entry point inside an approved disposable image. No remote inventory."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import ansible_runner

PROJECT = Path(__file__).resolve().parent / "project"
TASKS = {
    "Verify local-only scope": "scope",
    "Check current package state": "installed",
    "Reject a downgrade": "version",
    "Simulate exact candidate offline": "simulation",
    "Check package database health": "package_health",
}
CHECKS = tuple(TASKS.values())


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate")
    return dict(pairs)


def check(data):
    params = json.loads(data, object_pairs_hook=unique)
    selected = "selector" in params
    selector=params.pop("selector",None)
    if set(params) != {"package_name", "installed_version", "candidate_version", "request"}:
        raise ValueError("scope")
    request = params.pop("request")
    if not re.fullmatch("[a-f0-9]{64}", request):
        raise ValueError("request")
    if not re.fullmatch("[a-z0-9][a-z0-9+.-]{1,79}", params["package_name"]):
        raise ValueError("package")
    for name in ("installed_version", "candidate_version"):
        if not re.fullmatch("[0-9][A-Za-z0-9.+:~-]{0,95}", params[name]):
            raise ValueError("version")
    if selected:
        import runpy
        if selector.get("profile") in ("apt-guest/v1", "dnf-guest/v1"):
            guest = runpy.run_path(str(PROJECT.parent / "guest/controller.py"))
            return guest["run"](dict(params, selector=selector, request=request))
        trial=runpy.run_path(str(PROJECT.parent/"package_trial.py"))
        return trial["run"](dict(params,selector=selector,request=request),unique)
    events = []
    failed = False

    def observe(event):
        nonlocal failed
        state = event.get("event")
        if state in ("runner_on_failed", "runner_on_skipped", "runner_on_unreachable", "runner_on_async_failed"):
            failed = True
        if state == "runner_on_ok":
            item = event["event_data"]
            if (item.get("host") != "lab" or item.get("res", {}).get("changed") is not False
                    or len(events) >= len(CHECKS) or TASKS.get(item.get("task")) != CHECKS[len(events)]):
                failed = True
            else:
                events.append(CHECKS[len(events)])
        return False

    with tempfile.TemporaryDirectory() as directory:
        result = ansible_runner.run(
            private_data_dir=directory, project_dir=str(PROJECT), playbook="preflight.yml",
            inventory={"all": {"hosts": {"lab": {"ansible_connection": "local",
                       "ansible_python_interpreter": sys.executable}}}},
            extravars=params, quiet=True, timeout=35, event_handler=observe,
            envvars={"ANSIBLE_LOCAL_TEMP": directory+"/local", "ANSIBLE_REMOTE_TEMP": directory+"/remote",
                     "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORKS": "1", "LC_ALL": "C.UTF-8"})
    passed = result.rc == 0 and result.status == "successful" and not failed and tuple(events) == CHECKS
    return {"request": request, "completed": events, "state": "preflight_passed" if passed else "failed"}


if __name__ == "__main__":
    os.umask(0o077)
    try:
        body = sys.stdin.buffer.read(1025)
        if len(body) > 1024:
            raise ValueError("size")
        print(json.dumps(check(body), separators=(",", ":")))
    except Exception:
        sys.exit("Preflight unavailable or invalid")
