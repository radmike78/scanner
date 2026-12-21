"""Stream an approved flat artifact directory without loading any model or sending data."""
import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

HD = re.compile("[a-f0-9]{64}")
NAME = re.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
LIMIT = 64 << 30
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def check(ok):
    if not ok:
        raise ValueError("invalid model inventory input")


def unique(pairs):
    check(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def digest(value):
    return HD.fullmatch(value) and value != "0" * 64


def instant(value):
    check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)", value))
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def approved(data, pin):
    check(HD.fullmatch(pin) and hmac.compare_digest(hashlib.sha256(data).hexdigest(), pin))
    p = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    check(p["schema"] == "krino.trial-plan/v1" and p["basis"] in ("synthetic", "lab"))
    issued, until = instant(p["issued"]), instant(p["expires"])
    check(issued <= dt.datetime.now(dt.timezone.utc) < until <= issued + dt.timedelta(days=30))
    publisher = p["publisher"]
    artifacts = publisher["artifacts"]
    check(isinstance(artifacts, list) and 1 <= len(artifacts) <= 64 and digest(publisher["statement_sha256"]))
    names = set()
    primary = False
    total = 0
    for item in artifacts:
        check(set(item) == {"name", "bytes", "sha256", "role"})
        name = item["name"]
        check(NAME.fullmatch(name) and ".." not in name and not name.endswith(".") and name.lower() not in names)
        check(item["role"] in ("model", "index", "shard", "adapter", "tokenizer", "configuration", "retrieval"))
        check(type(item["bytes"]) is int and item["bytes"] > 0 and digest(item["sha256"]))
        check((name == publisher["name"]) == (item["role"] == "model"))
        if name == publisher["name"]:
            check(item["sha256"] == p["model_sha256"])
            primary = True
        total += item["bytes"]
        names.add(name.lower())
    check(primary and total <= LIMIT)
    return [a["name"] for a in artifacts], until


def identity(info):
    # Access time can change as a direct result of reading.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_uid, info.st_gid, info.st_nlink)


def measure(parent, name, remaining, *, read_plan=False):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
          and not info.st_mode & 0o022 and 0 < info.st_size <= remaining)
    digest = hashlib.sha256()
    with os.fdopen(os.open(name, FLAGS, dir_fd=parent), "rb") as f:
        check(identity(os.fstat(f.fileno())) == identity(info))
        if read_plan:
            data = f.read(info.st_size + 1)
            check(len(data) == info.st_size)
        else:
            left = info.st_size
            while left:
                block = f.read(min(left, 1 << 20))
                check(block)
                digest.update(block)
                left -= len(block)
            check(not f.read(1))
        check(identity(os.fstat(f.fileno())) == identity(info))
    if read_plan:
        return data
    return dict(name=name, sha256=digest.hexdigest(), bytes=info.st_size), identity(info)


def observe(root, plan, pin):
    check(root.is_absolute() and plan.is_absolute() and root.resolve(strict=True) == root
          and plan.resolve(strict=True) == plan and root not in plan.parents)
    names, deadline = approved(measure(None, plan, 256 << 10, read_plan=True), pin)
    fd = os.open(root, FLAGS | os.O_DIRECTORY)
    try:
        directory = os.fstat(fd)
        check(directory.st_uid == os.geteuid() and not directory.st_mode & 0o077)
        entries = set()
        with os.scandir(fd) as listing:
            for entry in listing:
                # Count unlisted entries, but never open them or export their names.
                check(len(entries) < 4096)
                entries.add(entry.name)
        remaining = LIMIT
        measurements, stamps = [], {}
        for name in names:
            if name in entries:
                file, stamps[name] = measure(fd, name, remaining)
                remaining -= file["bytes"]
                measurements.append(file)
        for name, stamp in stamps.items():
            check(stamp == identity(os.stat(name, dir_fd=fd, follow_symlinks=False)))
        check(identity(directory) == identity(root.lstat()) and identity(directory) == identity(os.fstat(fd)))
        measured = dt.datetime.now(dt.timezone.utc)
        check(measured < deadline)
        return {"plan_sha256": pin, "measured": measured.isoformat(),
                "complete": True, "unlisted": len(entries - set(names)), "files": measurements}
    finally:
        os.close(fd)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-pin", required=True, help="SHA-256 from the plan owner")
    parser.add_argument("--artifacts", type=Path, required=True, help="Absolute private directory authorized for measurement")
    args = parser.parse_args(argv)
    try:
        check(os.geteuid() != 0)
        result = observe(args.artifacts, args.plan, args.plan_pin)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError, RuntimeError):
        parser.exit(1, "Inventory refused. Check the plan, pin, validity window and private, stable, single-link files.\n")
    # Supply this object as artifact_inventory before the observer signs.
    print(json.dumps(result, separators=(",", ":")))
