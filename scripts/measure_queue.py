"""Measure saved assessment processing in the disposable PostgreSQL lab only."""

import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
from tempfile import TemporaryDirectory
import time


def cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def rss(pid):
    try:
        for line in Path("/proc", str(pid), "status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (ProcessLookupError, FileNotFoundError):
        pass
    return 0


def measure(base, workers):
    def command(verb, user, *args):
        return [str(base / "platform"), verb, "--config", str(base / user), *args]

    def count(query, *args):
        return int(subprocess.check_output(["psql", "-XAtq", "-d", "platform", *args],
                                           input=query.encode()))

    source = base / "results"
    body = source.read_bytes()
    revision = hashlib.sha256(body).hexdigest()
    jobs = []
    for _ in range(48):
        receipt = json.loads(subprocess.check_output(command(
            "submit", "app_a", "--input", str(source), "--format", "results",
            "--revision", revision, "--cache", "0")))
        if receipt["cached"]:
            raise RuntimeError("unexpected cache reuse")
        jobs.append(receipt["job"])
    if len(set(jobs)) != 48 or count("SELECT count(*) FROM krino.jobs WHERE state='queued';") != 48:
        raise RuntimeError("unexpected queue")
    with TemporaryDirectory(dir=base) as tmp:
        logs, procs = [], []
        peak, samples = 0, 0
        start_cpu = cpu()
        start = time.monotonic()
        try:
            for index in range(workers):
                log = Path(tmp, str(index))
                logs.append(log)
                with log.open("xb") as f:
                    procs.append(subprocess.Popen(command(
                        "worker", ["work_a", "work_b"][index], "--cpu", "500", "--memory", "256"
                    ), stderr=f, stdout=subprocess.DEVNULL))
            while time.monotonic() - start < 20:
                peak = max(peak, sum(rss(p.pid) for p in procs))
                samples += 1
                counts = [x.read_bytes().count(b'"state":"partial"') for x in logs]
                if sum(counts) == 48:
                    break
                if any(p.poll() is not None for p in procs):
                    raise RuntimeError("lost worker")
                time.sleep(.002)
            else:
                raise RuntimeError("batch timed out")
            elapsed = time.monotonic() - start
        finally:
            for p in procs:
                p.send_signal(signal.SIGTERM)
            for p in procs:
                if p.wait(timeout=10) != 0:
                    raise RuntimeError("drain failed")
        used = cpu() - start_cpu
        query = "SELECT count(*) FROM krino.jobs WHERE state='partial' AND id=ANY(:'ids'::uuid[]);"
        if count(query, "-v", "ids={" + ",".join(jobs) + "}") != 48:
            raise RuntimeError("incomplete batch")
        print(json.dumps(dict(workers=workers, processed=counts, seconds=round(elapsed, 4),
                              worker_cpu_seconds=round(used, 4), peak_summed_rss_kib=peak,
                              samples=samples, bytes_per_input=len(body))), flush=True)


if __name__ == "__main__":
    base = Path(os.environ["KRINO_TEST_CONFIG_DIR"])
    if (base.parent != Path("/tmp") or not base.name.startswith("krino-pg.")
            or str(base / "socket") != os.environ["KRINO_TEST_SOCKET"]
            or os.environ["PGHOST"] != os.environ["KRINO_TEST_SOCKET"]):
        raise SystemExit("private lab required")
    for n in (1, 2, 2, 1):
        measure(base, n)
