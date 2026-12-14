"""Prepare or activate the reviewed advisory pair. This tool never downloads data."""

import argparse
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile

import feed_lock as lock
from cli_provenance import verify_signature

MANIFEST = "krino-feeds.json"
CURRENT = "active.json"
SUFFIX = {"trivy": ".tar.gz", "grype": ".tar.zst"}


def encode(pins):
    return (json.dumps({"schema": "krino.feeds/v1", "feeds": pins},
                       sort_keys=True, separators=(",", ":")) + "\n").encode()


def check_dir(root):
    st = root.lstat()
    lock.require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
                 and stat.S_IMODE(st.st_mode) == 0o700)


def read_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        lock.require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit)
        raw = f.read(limit + 1)
        lock.require(len(raw) == st.st_size)
        return raw


def check_signature(raw, signature, key):
    lock.require(len(signature) == 64)
    # Verify the same bounded bytes that will be committed, even on removable media.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / MANIFEST).write_bytes(raw)
        (path / (MANIFEST + ".sig")).write_bytes(signature)
        verify_signature(path, MANIFEST, key, raw)


def current(root, key):
    record = lock.decode(read_file(root / CURRENT, 32768))
    raw = record["manifest"].encode()
    check_signature(raw, bytes.fromhex(record["signature"]), key)
    prior = lock.decode(raw)["feeds"]
    lock.require(raw == encode(prior))
    return prior


def filename(name, pin):
    return pin["archive"] + SUFFIX[name]


def verify_store(root, pins):
    names = []
    for name, pin in pins.items():
        path = root / filename(name, pin)
        lock.verify(path, pin["archive"], lock.LIMITS[name], pin.get("bytes"))
        names.append(path)
    return names


def install(source, root, pins):
    for name, pin in pins.items():
        leaf = filename(name, pin)
        if os.path.lexists(root / leaf):
            continue
        limit = lock.LIMITS[name]
        fd = os.open(source / leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src, tempfile.NamedTemporaryFile(dir=root) as tmp:
            st = os.fstat(fd)
            lock.require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit)
            remaining = st.st_size
            while remaining:
                chunk = src.read(min(remaining, 1 << 20))
                lock.require(chunk)
                tmp.write(chunk)
                remaining -= len(chunk)
            lock.require(not src.read(1))
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o400)
            os.fsync(tmp.fileno())
            lock.verify(Path(tmp.name), pin["archive"], limit, pin.get("bytes"))
            os.link(tmp.name, root / leaf)


def process(operation, root, key=None, source=None):
    check_dir(root)
    pins = lock.decode(lock.LOCK.read_bytes())
    lock.validate(pins, dt.datetime.now(dt.UTC))
    raw = encode(pins)
    # Serialize installation, prior-check and pointer publication on one filesystem.
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        if operation == "prepare":
            verify_store(root, pins)
            with (root / MANIFEST).open("xb") as out:
                out.write(raw)
            return [root / MANIFEST]
        if operation == "initialize":
            lock.require(not os.path.lexists(root / CURRENT))
        else:
            prior = current(root, key)
            lock.validate(pins, dt.datetime.now(dt.UTC), prior)
            if operation == "active":
                lock.require(prior == pins)
        if operation != "active":
            lock.require(read_file(source / MANIFEST, 16384) == raw)
            signature = read_file(source / (MANIFEST + ".sig"), 64)
            check_signature(raw, signature, key)
            install(source, root, pins)
        files = verify_store(root, pins)
        lock.validate(pins, dt.datetime.now(dt.UTC))
        if operation != "active":
            os.fsync(directory)
            with tempfile.NamedTemporaryFile(dir=root, delete=False) as tmp:
                stage = Path(tmp.name)
            try:
                with stage.open("wb") as out:
                    out.write(json.dumps({"manifest": raw.decode(), "signature": signature.hex()}).encode())
                    out.flush()
                    os.fsync(out.fileno())
                os.replace(stage, root / CURRENT)
                os.fsync(directory)
            finally:
                stage.unlink(missing_ok=True)
        return files
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="operation", required=True)
    for mode in ("prepare", "initialize", "update", "active"):
        cmd = modes.add_parser(mode)
        cmd.add_argument("directory", type=Path)
        if mode != "prepare":
            cmd.add_argument("--key", type=Path, required=True)
        if mode in ("initialize", "update"):
            cmd.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    for file in process(args.operation, args.directory, getattr(args, "key", None),
                        getattr(args, "source", None)):
        print(file.name)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Offline feeds rejected. Check approved pins, signature, time, permissions and archive integrity.") from None
