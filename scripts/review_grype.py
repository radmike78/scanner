"""Bounded offline review of a proposed public regression archive. Never stage it."""
import argparse
import hashlib
import json
import os
import stat
import subprocess
import tarfile
import tempfile

import feed_lock


def require(condition):
    if not condition:
        raise ValueError("archive review failed")


def capacity(compressed, database, retained=0):
    """Review only. Even a small file still needs freshness and reader approval."""
    require(0 < compressed <= 250_000_000 and 0 < database <= 3 << 30 and 0 <= retained <= 3 << 30)
    blocks = []
    if compressed > feed_lock.LIMITS["grype"]:
        blocks.append("regression archive")
    if database > 2 << 30:
        blocks.extend(["live worker", "attestation and assurance", "coverage producer"])
    return {"size_blocks": blocks, "activation": False,
            "two_copy_staging_bytes": 2 * (compressed + database),
            "with_active_and_rollback_bytes": 2 * (compressed + database + retained) if retained else None}


def measure(stream, limit):
    return inspect(stream, limit)[0]


def inspect(stream, limit, sink=None):
    # Accept exactly one plain database, followed only by tar padding.
    header = tarfile.TarInfo.frombuf(stream.read(512), "utf-8", "strict")
    require(header.name == "vulnerability.db" and header.type == tarfile.REGTYPE
            and not header.linkname and 0 < header.size <= limit - 1536)
    # Inspect the SQLite envelope without opening a database or trusting SQL.
    meta = stream.read(100)
    require(len(meta) == 100 and meta[:16] == b"SQLite format 3\0")
    page = int.from_bytes(meta[16:18], 'big')
    if page == 1:
        page = 65536
    require(512 <= page <= 65536 and page & (page - 1) == 0)
    require(meta[18] in (1, 2) and meta[19] in (1, 2))
    require(meta[24:28] == meta[92:96] and
            int.from_bytes(meta[28:32], 'big') * page == header.size)
    checksum = hashlib.sha256(meta)
    if sink is not None:
        sink.write(meta)
    left = header.size - len(meta)
    while left:
        block = stream.read(min(left, 1 << 20))
        require(block)
        checksum.update(block)
        if sink is not None:
            sink.write(block)
        left -= len(block)
    total = header.size + 512
    while True:
        block = stream.read(min(65536, limit - total + 1))
        if not block:
            break
        total += len(block)
        require(total <= limit and not any(block))
    require(total % 512 == 0 and total >= header.size + 1536)
    return total, header.size, checksum.hexdigest()


def review(path, digest, compressed, expanded, retained=0):
    require(0 < compressed <= 250_000_000 and 0 < expanded <= 3 << 30)
    # Decode a private copy of exactly the verified bytes. No expanded files.
    with tempfile.TemporaryFile() as copy:
        h = hashlib.sha256()
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
            info = os.fstat(src.fileno())
            require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= compressed)
            while block := src.read(min(1 << 20, compressed - copy.tell() + 1)):
                require(copy.tell() + len(block) <= compressed)
                h.update(block)
                copy.write(block)
        require(copy.tell() == info.st_size and h.hexdigest() == digest)
        copy.seek(0)
        with subprocess.Popen(["timeout", "-k", "5", "90", "zstd", "-dc", "--memory=128MB"],
                              stdin=copy, stdout=subprocess.PIPE) as proc:
            try:
                size, dbsize, dbhash = inspect(proc.stdout, expanded)
                require(proc.wait(timeout=5) == 0)
            finally:
                if proc.poll() is None:
                    proc.stdout.close()
                    proc.terminate()
        return {"sha256": digest, "compressed_bytes": info.st_size, "expanded_bytes": size,
                "review_only": True, "database_bytes": dbsize, "database_sha256": dbhash,
                **capacity(info.st_size, dbsize, retained)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("sha256")
    parser.add_argument("--compressed", type=int, default=230_000_000)
    parser.add_argument("--expanded", type=int, required=True)
    parser.add_argument("--retained-database-bytes", type=int, default=0)
    args = parser.parse_args()
    print(json.dumps(review(args.archive, args.sha256, args.compressed, args.expanded, args.retained_database_bytes)))
