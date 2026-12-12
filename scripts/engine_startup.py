"""Linux amd64 integration check for fixed, version-only local diagnostics."""
import argparse
import json
import os
from pathlib import Path
import resource
import selectors
import signal
import statistics
import subprocess
import tempfile
import time


def require(condition, problem):
    if not condition:
        raise RuntimeError(problem)


def run(tools, *flags, expected=0):
    args = ["bin/krino", "engine-check", "--tools-dir", tools, *flags]
    result = subprocess.run(args, capture_output=True, timeout=90)
    data = json.loads(result.stdout)
    if result.returncode != expected:
        raise RuntimeError([(r["tool"], r["state"]) for r in data["results"]])
    return data


def active_sandbox(pid, deadline):
    # Wait for a real child in the isolated startup phase. Interrupting the
    # initial hash would only exercise cancellation inside the parent.
    while time.monotonic() < deadline:
        state = subprocess.run(["/usr/bin/ps", "--ppid", str(pid), "-o", "pid=,comm="],
                               capture_output=True, text=True, timeout=2)
        for line in state.stdout.splitlines():
            child, name = line.split(maxsplit=1)
            if name == "bwrap":
                return Path("/proc") / child
        time.sleep(0.01)
    raise RuntimeError("could not observe isolated startup")


def interrupt(tools):
    args = ["bin/krino", "engine-check", "--tools-dir", tools,
            "--progress", "--parallel", "1", "--rounds", "10"]
    # Read from the unbuffered pipe so select cannot miss buffered events.
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          bufsize=0) as proc, selectors.DefaultSelector() as sel:
        try:
            sel.register(proc.stderr, selectors.EVENT_READ)
            deadline = time.monotonic() + 15
            while True:
                require(sel.select(max(0, deadline - time.monotonic())), "no progress")
                event = json.loads(proc.stderr.readline())
                if event["tool"] == "trivy" and event["state"] == "running":
                    break
            child = active_sandbox(proc.pid, deadline)
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=5)
            require(proc.returncode == 1, "unexpected shutdown status")
            require(not child.exists(), "launcher was not reaped")
            states = [r["state"] for r in json.loads(out)["results"]]
            require(states == ["version_verified"] + ["cancelled"] * 3, "lost cancellation")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def validate(tools):
    with tempfile.TemporaryDirectory() as tmp:
        incomplete = Path(tmp)
        (incomplete / "trivy").write_bytes(b"inert input")
        (incomplete / "trivy").chmod(0o500)
        (incomplete / "grype").symlink_to(tools / "grype")
        statuses = [v["state"] for v in run(incomplete, expected=1)["results"]]
        require(statuses == ["version_verified", "invalid_executable",
                             "unreadable", "unavailable"], "missing or unsafe tool accepted")
    timed = run(tools, "--timeout", "1ns", expected=1)
    require([r["state"] for r in timed["results"]] == ["timed_out"] * 4, "deadline missed")
    limited = run(tools, "--memory-mib", "3000", "--parallel", "4")
    require(limited["slots"] == limited["peak_in_flight"] == 1, "memory budget ignored")
    limited = run(tools, "--scratch-mib", "1", "--parallel", "4")
    require(limited["slots"] == limited["peak_in_flight"] == 1, "scratch budget ignored")
    interrupt(tools)


def measure(tools, parallel):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter_ns()
    result = run(tools, "--parallel", str(parallel), "--rounds", "2")
    wall = time.perf_counter_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    require(result["peak_in_flight"] == parallel, "insufficient parallel capacity")
    names = ["krino", "trivy", "grype", "clairctl"]
    rows = result["results"]
    require([r["tool"] for r in rows] == names * 2, "unexpected tool list")
    require(all(r["state"] == "version_verified" for r in rows), "startup failed")
    require([r["reused_verified_bytes"] for r in rows] == [False] * 4 + [True] * 4,
            "wrong reuse state")
    require(rows[0]["version"] and [r["version"] for r in rows[1:4]] ==
            ["0.77.0", "0.122.1", "4.9.0"], "version mismatch")
    for a, b in zip(rows[:4], rows[4:]):
        require(a["executable_sha256"] == b["executable_sha256"], "identity changed")
    first, repeat = result["round_elapsed_ns"]
    return {"slots": parallel, "first_ms": first / 1e6, "repeat_ms": repeat / 1e6,
            "both_wall_ms": wall / 1e6,
            "both_cpu_s": (after.ru_utime - before.ru_utime + after.ru_stime - before.ru_stime),
            "input_blocks": after.ru_inblock - before.ru_inblock,
            "output_blocks": after.ru_oublock - before.ru_oublock}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path)
    parser.add_argument("--samples", type=int, default=5, choices=range(1, 21))
    args = parser.parse_args()
    tools = args.tools.resolve(strict=True)
    require(os.geteuid() != 0, "use an unprivileged account")
    validate(tools)
    trials = []
    for n in range(args.samples):
        for slots in ((1, 2) if n % 2 == 0 else (2, 1)):
            trials.append(measure(tools, slots))
    medians = {s: {m: statistics.median(t[m] for t in trials if t["slots"] == s)
                   for m in ("first_ms", "repeat_ms", "both_wall_ms", "both_cpu_s")}
               for s in (1, 2)}
    print(json.dumps({
        "scope": "Local version startup only, OS page cache uncontrolled",
        "child_max_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        "medians": medians, "trials": trials,
    }, indent=2))


if __name__ == "__main__":
    main()
