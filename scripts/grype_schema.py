"""Bounded, offline SQLite metadata probe for already hash-verified snapshots."""
import hashlib
import json
from pathlib import Path
import resource
import sqlite3
import sys


def fingerprint(path):
    # Never execute database-supplied SQL or load an extension.
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    uri = path.absolute().as_uri() + "?mode=ro&immutable=1"
    db = sqlite3.connect(uri, uri=True, timeout=0)
    try:
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1 << 20)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        entries = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema "
                             "ORDER BY type,name,tbl_name,sql LIMIT 2049")
        h = hashlib.sha256()
        count = 0
        for row in entries:
            count += 1
            if count > 2048:
                raise ValueError("schema too large")
            h.update(json.dumps(row, separators=(",", ":")).encode()+b"\n")
        if not count:
            raise ValueError("missing schema")
        return h.hexdigest()
    finally:
        db.close()


if __name__ == "__main__":
    print(fingerprint(Path(sys.argv[1])))
