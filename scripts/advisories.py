"""Stage a bounded snapshot of public Go advisories for local dependency checks."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from zipfile import ZipFile

ENTRY = re.compile(r"(?:index/(?:db|modules|vulns)|ID/GO-[0-9]{4}-[0-9]+)\.json")


def unpack(archive, target):
    target.mkdir(mode=0o700)
    (target / "index").mkdir()
    (target / "ID").mkdir()
    with ZipFile(archive) as db:
        entries = db.infolist()
        if len(entries) > 50000 or sum(item.file_size for item in entries) > 128 << 20:
            raise ValueError("advisory archive exceeds limits")
        for item in entries:
            if not ENTRY.fullmatch(item.orig_filename) or item.file_size > 64 << 20:
                raise ValueError("unexpected advisory entry")
            with (target / item.filename).open("xb") as out:
                out.write(db.read(item))
    modified = json.loads((target / "index/db.json").read_bytes())["modified"]
    updated = datetime.fromisoformat(modified.replace("Z", "+00:00"))
    age = datetime.now(timezone.utc) - updated
    # The date is when the Go team last changed the database, not when it was
    # fetched. They can go more than a week without a change, as over a
    # holiday, and a check nobody here can fix teaches people to ignore it.
    # Fourteen days still catches a copy that has stopped moving.
    if age < timedelta(0) or age > timedelta(days=14):
        raise ValueError("advisory index timestamp is stale or in the future")
    for name in ("modules", "vulns"):
        if not json.loads((target / f"index/{name}.json").read_bytes()):
            raise ValueError("missing advisory index")
    if not any((target / "ID").iterdir()):
        raise ValueError("empty advisory database")
    with archive.open("rb") as f:
        print("Advisory archive SHA-256", hashlib.file_digest(f, "sha256").hexdigest())


if __name__ == "__main__":
    unpack(Path(sys.argv[1]), Path(sys.argv[2]))
