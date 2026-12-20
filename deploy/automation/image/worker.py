"""Run one authorized batch in a dedicated, quota-limited rootless account."""
import concurrent.futures
import fcntl
import os
from pathlib import Path
import resource
import signal
import shutil
import sys
import threading
import time

from provider import CANCEL, TRIAL, SYFT, authorize, build, compare, encode, hashed, inspect, pod, private, probe, require, sha


def persist(folder, state, **data):
    last = folder / "state.json"
    row = {"state": state, "at": time.time(), "production_authorized": False, **data}
    previous = hashed(last) if last.exists() else ""
    row["previous"] = previous
    raw = encode(row)
    with (folder / "history.jsonl").open("ab") as stream:
        stream.write(raw+b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    tmp = folder / ".next"
    with tmp.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(last)
    sync_dir(folder)
    return row


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def recover(root):
    # Only while the tenant's exclusive writer lock is held.
    for path in root.glob("*/state.json"):
        from provider import read
        if read(path)["state"] in ("build queued", "building", "candidate constructed",
                                   "validation in progress"):
            persist(path.parent, "quarantined", reason="worker interruption")


def trial(job, root, source, syft, plan, plan_hash, reuse):
    token = sha(encode(job))
    folder = root / (plan["nonce"]+"-"+token)
    require(time.time() < plan["expires"], "permit expired before dispatch")
    persist(folder, "building", plan=plan_hash)
    start = time.monotonic()
    try:
        lock, cache = reuse
        key = (job["family"], job["inputs"]["probe"], job["inputs"].get("python-plan.json"))

        def exercise(image, updated):
            row = probe(image, plan["thresholds"])
            if "python-plan.json" in job["inputs"]:
                from pythonlock import check_client
                observed = check_client(image, updated)
                row["python_client"] = bool(observed)
                if plan.get("runtime_inventory"):
                    row.update(observed)
                row["passed"] = row["passed"] and row["python_client"]
            return row

        with lock:
            owner = key not in cache
            promise = cache.setdefault(key, concurrent.futures.Future())
        if owner:
            try:
                before, old = build(job, source, folder / "original", syft, False)
                promise.set_result((before, old, folder / "original"))
            except BaseException as err:
                promise.set_exception(err)
                raise
        else:
            before, old, previous = promise.result(timeout=360)
            shutil.copytree(previous, folder / "original", copy_function=os.link)
        require(time.time() < plan["expires"], "permit expired during build")
        baseline = exercise(before["image_id"], False)
        require(baseline["passed"], "baseline failed")
        gated = "console" in plan and "python-plan.json" in job["inputs"]
        if gated:
            from approval import wait_for_approval, active, stage
            require(plan.get("original",before["manifest"])==before["manifest"], "original substitution")
            decisions = wait_for_approval(root, plan, job, before["manifest"])
            # Recheck every input after a potentially long human review.
            require(all(hashed(source / n, 32 << 20) == h for n,h in job["inputs"].items()), "source changed")
            active(decisions, plan)
            TRIAL.stop=decisions/"stop"
            stage(root,"Building")
        candidate, new = build(job, source, folder / "candidate", syft, True)
        require(before["manifest"] != candidate["manifest"], "no change")
        persist(folder, "candidate constructed", manifest=candidate["manifest"])
        persist(folder, "validation in progress")
        changed = compare(old, new, job["delta"])
        require(before["config"] == candidate["config"], "image configuration drift")
        if gated:
            active(decisions, plan)
            stage(root,"Validating")
        first = exercise(candidate["image_id"], True)
        second = exercise(candidate["image_id"], True)
        origin, _, _ = inspect(folder / "original/image", before["image_id"])
        require("sha256:"+hashed(origin) == before["manifest"], "original image lost")
        restored = exercise(before["image_id"], False)
        tests = {"original": baseline, "candidate": first, "restart": second, "recovery": restored}
        if gated:
            active(decisions, plan)
        passed = all(v["passed"] for v in tests.values()) and not job["negative"]
        require(time.time() < plan["expires"], "expired trial")
        if not passed:
            persist(folder, "validation failed", reason="application contract")
        result = persist(folder, "validation pending" if passed else "quarantined", tenant=plan["tenant"],
                         trial=plan["nonce"], owner=plan["owner"], plan=plan_hash, job=token,
                         family=job["family"], platform=job["platform"], action=job["action"],
                         original=before, candidate=candidate, tests=tests, changes=changed,
                         security="unverified", elapsed_s=round(time.monotonic()-start, 3))
        if gated:
            stage(root,"Recording evidence")
        print(encode(result).decode(), flush=True)
        return result
    except BaseException:
        persist(folder, "quarantined", reason="trial incomplete")
        if "console" in plan and "python-plan.json" in job["inputs"]:
            from approval import stage
            stage(root,"Quarantined")
        raise
    finally:
        TRIAL.stop=None


def execute(root, source, pin, tenant, syft):
    private(root)
    require(os.geteuid() != 0 and root.name == tenant and root.resolve() != source.resolve(),
            "dedicated tenant lab required")
    require(hashed(syft) == SYFT, "wrong Syft version")
    require(pod("info", "--format", "{{.Host.Security.Rootless}}").strip()
            == b"true" and Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "rootless cgroup v2 required")
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Interrupted jobs cannot be automatically retried or approved.
        recover(root)
        plan = authorize(source, pin, tenant, time.time())
        plan_hash = sha(encode(plan))
        reservation = root / (plan["nonce"]+".reserved")
        with reservation.open("xb") as stream:
            stream.write(encode({"plan": plan_hash, "tenant": tenant, "authority": pin}))
            stream.flush()
            os.fsync(stream.fileno())
        sync_dir(root)
        for job in plan["jobs"]:
            path = root / (plan["nonce"]+"-"+sha(encode(job)))
            path.mkdir(mode=0o700)
            persist(path, "build queued", plan=plan_hash)
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(plan["workers"]) as pool:
            reuse = threading.Lock(), {}
            futures = [pool.submit(trial, job, root, source, syft, plan, plan_hash, reuse) for job in plan["jobs"]]
            results = [f.result() for f in futures]
        elapsed = time.monotonic()-start
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        storage = {(x.stat().st_dev, x.stat().st_ino): x.stat().st_blocks*512
                   for x in root.rglob("*") if x.is_file()}
        stats = dict(workers=plan["workers"], trials=len(results), seconds=elapsed, trials_s=len(results)/elapsed,
                     child_cpu_s=usage.ru_utime+usage.ru_stime, largest_child_kib=usage.ru_maxrss,
                     disk_bytes=sum(storage.values()))
        (root / (plan["nonce"]+".metrics")).write_bytes(encode(stats))
        print(encode(stats).decode(), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: CANCEL.set())
    execute(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4], Path(sys.argv[5]))
