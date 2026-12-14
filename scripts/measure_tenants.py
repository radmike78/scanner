"""Run only inside test_platform.sh's disposable PostgreSQL instance."""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time

from measure_queue import cpu, rss


def sql(statement, *args):
    return subprocess.check_output(
        ["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", "platform", *args],
        input=statement.encode(), timeout=20).decode().strip()


def command(verb, role, *args):
    return [str(base / "platform"), verb, "--config", str(base / role), *args]


def run(verb, role, *args):
    return subprocess.check_output(command(verb, role, *args), timeout=30)


def denied(*args):
    r = subprocess.run(command(*args), capture_output=True, timeout=15)
    if r.returncode <= 0 or r.stdout:
        raise RuntimeError("expected a closed failure without output")


def outage():
    # Force fresh SCRAM connections on each attempt.
    run("ready", "tcp")
    sql("ALTER ROLE read_a VALID UNTIL 'yesterday'")
    denied("ready", "tcp")
    sql("ALTER ROLE read_a VALID UNTIL 'infinity'")
    run("ready", "tcp")
    pg = ["pg_ctl", "-D", str(base / "data"), "-w", "-t", "30"]
    start = time.monotonic()
    subprocess.run([*pg, "-m", "fast", "stop"], check=True, stdout=subprocess.DEVNULL)
    denied("ready", "tcp")
    subprocess.run([*pg, "-l", str(base / "server.log"), "start"], check=True,
                   stdout=subprocess.DEVNULL)
    run("ready", "tcp")
    return round(time.monotonic() - start, 4)


def inputs(copies, tenant):
    source = json.loads((base / "results").read_bytes())
    items = source["assets"]
    source["assets"] = []
    for i in range(copies):
        for a in items:
            # Replace every occurrence, including nested engine subject IDs.
            uid = hashlib.sha256(f"{tenant}/{i}/{a['id']}".encode()).hexdigest()
            source["assets"].append(json.loads(json.dumps(a).replace(a["id"], "sha256:" + uid)))
    path = base / ("load-" + tenant)
    data = json.dumps(source, separators=(",", ":")).encode()
    path.write_bytes(data)
    return str(path), hashlib.sha256(data).hexdigest(), len(data), len(source["assets"])


def loopback():
    # RX includes both directions on lo. TX would count the same bytes twice.
    # Namespace-wide, so unrelated local traffic may also be present.
    return int(Path("/sys/class/net/lo/statistics/rx_bytes").read_text())


def workers(expected, copies, waves, submit):
    processes, logs = [], []
    peak, samples = 0, 0
    traffic = loopback() if os.environ.get("KRINO_TLS_LOAD") == "1" else None
    wave = 1
    submit_cost = 0
    cost = cpu()
    start = time.monotonic()
    completed = False
    try:
        for name in ("work_a", "work_c"):
            path = base / f"{name}-{copies}.log"
            logs.append(path)
            with path.open("xb") as stream:
                processes.append(subprocess.Popen(command("worker", name, "--cpu", "500",
                                                          "--memory", "256"),
                                                  stdout=subprocess.DEVNULL, stderr=stream))
        while time.monotonic() - start < 60 + 5 * waves:
            peak = max(peak, sum(rss(p.pid) for p in processes))
            samples += 1
            if any(p.poll() is not None for p in processes):
                raise RuntimeError("worker exited")
            if all(p.read_bytes().count(b'"state":"partial"') == expected * wave for p in logs):
                if wave == waves:
                    break
                prior = cpu()
                submit()
                submit_cost += cpu() - prior
                wave += 1
            time.sleep(.005)
        else:
            raise RuntimeError("batch timed out")
        elapsed = time.monotonic() - start
        completed = True
    finally:
        for p in processes:
            p.send_signal(signal.SIGTERM)
        status = [p.wait(timeout=10) for p in processes]
        if completed and any(status):
            raise RuntimeError("worker failed to drain")
    received = None if traffic is None else loopback() - traffic
    if received is not None and received <= 0:
        raise RuntimeError("missing loopback traffic")
    return dict(elapsed_s=round(elapsed, 4), jobs_s=round(2 * expected * waves / elapsed, 2),
                waves=waves, namespace_loopback_bytes=received,
                worker_cpu_s=round(cpu() - cost - submit_cost, 4), peak_worker_rss_kib=peak, samples=samples)


def db_sample():
    # PostgreSQL 14+. Sample after the restart to avoid discontinuities.
    # Worker clients disconnect on drain, publishing their counters.
    return json.loads(sql("""
        SELECT row_to_json(sample) FROM (
            SELECT xact_commit, xact_rollback, blks_read, blks_hit,
                   tup_inserted, tup_updated, temp_bytes, deadlocks,
                   active_time AS active_ms, blk_read_time AS block_read_ms,
                   pg_wal_lsn_diff(pg_current_wal_insert_lsn(), '0/0') AS wal_bytes
            FROM pg_stat_database WHERE datname = current_database()
        ) sample
    """))


def db_delta(previous):
    counters = {name: round(value - previous[name], 3)
                for name, value in db_sample().items()}
    if (min(counters.values()) < 0 or not counters["wal_bytes"]
            or not counters["xact_commit"] or counters["deadlocks"]):
        raise RuntimeError("invalid database sample or deadlock")
    return counters


def measure(copies, per_tenant, interrupt=False, waves=1):
    jobs = {"blue": [], "green": []}
    size = "SELECT pg_database_size(current_database())"
    before = int(sql(size))
    inputs_by_tenant = {name: inputs(copies, name) for name in jobs}
    _, _, length, assets = inputs_by_tenant["blue"]

    def submit():
        for _ in range(per_tenant):
            for name, login in (("blue", "app_a"), ("green", "app_b")):
                path, rev, length, assets = inputs_by_tenant[name]
                receipt = json.loads(run("submit", login, "--format", "results", "--cache", "0",
                                         "--revision", rev, "--input", path))
                if receipt["cached"]:
                    raise RuntimeError("unexpected cache reuse")
                jobs[name].append(receipt["job"])

    submit()
    restart = outage() if interrupt else None
    previous = db_sample()
    result = workers(per_tenant, copies, waves, submit)
    per_tenant *= waves
    result["postgres"] = db_delta(previous)
    latencies = {}
    for tenant, ids in jobs.items():
        values = sql("""
          SELECT count(*), round(percentile_cont(.95) WITHIN GROUP
             (ORDER BY extract(epoch FROM a.occurred-j.created)*1000)::numeric,2),
             sum(octet_length(s.snapshot)),sum(s.gaps)
          FROM krino.jobs j JOIN krino.audit a ON a.job=j.id AND a.tenant=j.tenant
          JOIN krino.assessments s ON s.job=j.id AND s.tenant=j.tenant
          WHERE a.action='running' AND j.state='partial' AND j.attempts=1
            AND j.id=ANY(:'ids'::uuid[]) AND j.tenant=:'tenant'
            AND (SELECT count(*) FROM krino.inventory i
                 WHERE i.job=j.id AND i.tenant=j.tenant)=:assets;
          """, "-v", "ids={" + ",".join(ids) + "}", "-v", "tenant=" + tenant,
                     "-v", "assets=" + str(assets)).split("|")
        if int(values[0]) != per_tenant or int(values[3]) < per_tenant:
            raise RuntimeError("missing or misclassified tenant results")
        latencies[tenant] = dict(queue_p95_ms=float(values[1]), snapshot_bytes=int(values[2]))
    denied("report", "read_a", "--job", jobs["green"][0], "--format", "dashboard")
    start = time.monotonic()
    output = run("report", "read_a", "--job", jobs["blue"][0], "--format", "dashboard")
    if b"Demo checkout" not in output:
        raise RuntimeError("missing report")
    result.update(dashboard_ms=round((time.monotonic() - start) * 1000, 2),
                  dashboard_bytes=len(output), jobs_per_tenant=per_tenant,
                  db_growth_bytes=int(sql(size)) - before, tenants=latencies,
                  assets_per_job=assets, input_bytes=length, restart_s=restart)
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    base = Path(os.environ["KRINO_TEST_CONFIG_DIR"])
    if (os.environ.get("PGHOSTADDR") or os.environ.get("PGSERVICE")
            or base.parent != Path("/tmp") or not base.name.startswith("krino-pg.")
            or base.resolve() != base or base.stat().st_uid != os.getuid()
            or base.stat().st_mode & 0o077 or os.getuid() == 0
            or str(base / "socket") != os.environ["KRINO_TEST_SOCKET"]
            or os.environ["PGHOST"] != os.environ["KRINO_TEST_SOCKET"]
            or sql("SHOW data_directory") != str(base / "data")):
        raise SystemExit("private lab required")
    measure(1, 4, interrupt=True)
    if os.environ.get("KRINO_SCALE_TEST") == "1":
        for scale in (8, 32, 128):
            measure(scale, 4)
    if os.environ.get("KRINO_TLS_LOAD") == "1":
        measure(256, 8)
        measure(64, 4, waves=30)
