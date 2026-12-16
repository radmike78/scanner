"""Two-tenant signed reassessment load. Disposable test_platform.sh cluster only."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import measure_tenants as lab
from measure_queue import cpu, rss


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def options(name, plan):
    return ["--key", str(base / (name + ".pub")), "--key-sha256",
            (base / (name + ".pin")).read_text(), "--plan", str(base / plan)]


def notices(role):
    cursor, batches = 0, []
    while True:
        page = json.loads(lab.run("software-notices", role, "--after", str(cursor)))
        if not page:
            return batches
        for item in page:
            require(item["sequence"] > cursor, "cursor rollback")
            cursor = item["sequence"]
            batches.append(item)


def scheduled_retry():
    # Supply two previously accepted decisions only after the first cycle.
    plan = json.loads((base / "blue.json").read_bytes())
    plan["targets"] = plan["targets"][:2]
    (base / "retry.json").write_text(json.dumps(plan))
    inbox = base / "delayed"
    inbox.mkdir(mode=0o700)
    path = base / "polls"
    with path.open("xb") as log:
        watcher = subprocess.Popen(lab.command("software-fleet", "app_a",
                                   *options("blue", "retry.json"),
                                   "--inbox", str(inbox), "--interval", "30"), stdout=log)
        try:
            start = time.monotonic()
            for index in (0, 1):
                while path.read_bytes().count(b"\n") <= index:
                    require(watcher.poll() is None and time.monotonic() - start < 60,
                            "scheduled review timed out")
                    time.sleep(.1)
                result = json.loads(path.read_bytes().splitlines()[index])
                require(result["new_notices"] == result["queued"] == 0, "duplicate intake")
                if not index:
                    require(result["unavailable"] == 2, "missing files treated as accepted")
                    for row in plan["targets"]:
                        for suffix in (".json", ".sig"):
                            name = row["baseline"] + suffix
                            (inbox / name).write_bytes((base / "blue" / name).read_bytes())
                else:
                    require(result["partial"] == 2, "missing poll retry")
        finally:
            watcher.terminate()
            require(watcher.wait(timeout=10) == 0, "watcher shutdown failed")
    print("Scheduled retry after delayed delivery, duplicate prevention and SIGTERM passed.")


def simulate():
    tenants = [("blue", "app_a"), ("green", "app_b")]
    for name, _ in tenants:
        plan = json.loads((base / (name + ".json")).read_bytes())
        require(len(plan["targets"]) == 500 and len(plan["owners"]) == 10, "wrong scale")
        for wave in range(2):
            part = dict(plan, targets=plan["targets"][250 * wave:250 * (wave + 1)])
            (base / f"{name}-{wave}").write_text(json.dumps(part))

    size = "SELECT pg_database_size(current_database())"
    initial = int(lab.sql(size))
    sample = lab.db_sample()
    started, cost = time.monotonic(), cpu()
    processes, managers = [], []
    peak, samples = 0, 0

    def tick():
        nonlocal samples, peak
        require(time.monotonic() - started < 240, "fleet timeout")
        require(all(p.poll() is None for p in processes), "lost worker")
        peak = max(peak, sum(rss(p.pid) for p in processes + managers))
        samples += 1
        time.sleep(.01)

    def cycle(plan, phase):
        managers.clear()
        for name, role in tenants:
            with (base / (name + ".out")).open("wb") as output:
                managers.append(subprocess.Popen(lab.command(
                    "software-fleet", role, *options(name, name + plan),
                    "--inbox", str(base / name)), stdout=output))
        while any(p.poll() is None for p in managers):
            tick()
        for (name, _), proc in zip(tenants, managers):
            require(proc.wait() == 0, "fleet intake failed")
            result = json.loads((base / (name + ".out")).read_bytes())
            require(result["tenant"] == name and not result["unavailable"], "incomplete tenant")
            if phase == "queue":
                require(result["queued"] == 250, "duplicate or lost intake")
            else:
                require(result["partial"] == result["overdue"] == result["outstanding"] == 500
                        and not result["queued"], "missing actions")
                require(result["new_notices"] == (1500 if phase == "record" else 0),
                        "missed or repeated notice")

    try:
        logs = []
        for role in ("work_a", "work_c"):
            path = base / (role + ".fleet")
            logs.append(path)
            with path.open("xb") as log:
                processes.append(subprocess.Popen(lab.command(
                    "worker", role, "--cpu", "500", "--memory", "256"), stderr=log))
        for wave in range(2):
            cycle("-" + str(wave), "queue")
            while not all(path.read_bytes().count(b'"state":"partial"') == 250 * (wave + 1)
                          for path in logs):
                tick()
        worker_elapsed = time.monotonic() - started
        cycle(".json", "record")
        elapsed = time.monotonic() - started
    finally:
        for proc in managers + processes:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
        for proc in managers + processes:
            require(proc.wait(timeout=10) == 0, "failed to drain")

    used = cpu() - cost
    growth = int(lab.sql(size)) - initial
    delta = lab.db_delta(sample)
    measured_peak, measured_samples = peak, samples
    processes.clear()
    cycle(".json", "repeat")
    counts = []
    for name, role in tenants:
        batches = [b for b in notices(role) if b["notices"][0]["workload"] != "staging"]
        ids = {t["baseline"] for t in json.loads((base / (name + ".json")).read_bytes())["targets"]}
        require(len(batches) == 500 and {b["baseline"] for b in batches} == ids,
                "wrong tenant or repeated batch")
        for batch in batches:
            require({n["change"] for n in batch["notices"]} ==
                    {"new_observation", "new_proposal", "deadline_missed"}
                    and all(n["workload"].startswith(name + "-") for n in batch["notices"]),
                    "invalid alert or cross-tenant leak")
        counts.append(sum(len(b["notices"]) for b in batches))
    before = time.monotonic()
    page = lab.run("software-fleet-report", "read_a", *options("blue", "blue.json"), "--dashboard")
    render = time.monotonic() - before
    require(page.count(b"Campaign and evidence") == 500 and b"green-host" not in page,
            "incomplete dashboard")
    if os.environ.get("KRINO_FLEET_HTML"):
        path = Path(os.environ["KRINO_FLEET_HTML"])
        require(path.is_absolute(), "absolute output path required")
        with path.open("xb") as output:
            output.write(page)
    (base / "fleet-batches").write_bytes(json.dumps(notices("read_a")).encode())
    print(json.dumps(dict(profile="signed synthetic fleet", inventories=1000, tenants=2,
                          applications_per_tenant=10, notices=counts, repeated_notices=0,
                          submit_worker_seconds=round(worker_elapsed, 3),
                          elapsed_seconds=round(elapsed, 3), inventories_s=round(1000 / elapsed, 2),
                          child_cpu_seconds=round(used, 3), samples=measured_samples,
                          sampled_summed_rss_kib=measured_peak, db_growth_bytes=growth, postgres=delta,
                          dashboard_seconds=round(render, 3), dashboard_bytes=len(page)), sort_keys=True))


if __name__ == "__main__":
    base = lab.base = Path(os.environ["KRINO_TEST_CONFIG_DIR"])
    require(not os.environ.get("PGHOSTADDR") and not os.environ.get("PGSERVICE")
            and base.parent == Path("/tmp") and base.name.startswith("krino-pg.")
            and base.resolve() == base and base.stat().st_uid == os.getuid()
            and not base.stat().st_mode & 0o077 and os.getuid() != 0
            and str(base / "socket") == os.environ["KRINO_TEST_SOCKET"] == os.environ["PGHOST"]
            and lab.sql("SHOW data_directory") == str(base / "data"), "disposable fleet lab required")
    if sys.argv[1:] == ["restore"]:
        require(notices("recovered-read_a") == json.loads((base / "fleet-batches").read_bytes()),
                "changed notification history")
        print("Restored tenant notification history matched every batch.")
    else:
        simulate()
        scheduled_retry()
