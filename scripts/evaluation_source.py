"""Build a history-free, offline Git pack for a reviewed evaluation checkout."""
import argparse
from pathlib import Path
import subprocess

from build_evidence import command


def snapshot(target):
    if command("git", "status", "--porcelain") or target.resolve().is_relative_to(Path.cwd()):
        raise ValueError("Use a clean checkout and an external output path")
    revision = command("git", "rev-parse", "HEAD")
    objects = {revision, command("git", "rev-parse", revision+"^{tree}")}
    entries = subprocess.check_output(["git", "ls-tree", "-rtz", revision])
    for record in entries.split(b"\0")[:-1]:
        mode, kind, oid = record.split(b"\t", 1)[0].split()
        if (mode, kind) not in {(b"040000", b"tree"), (b"100644", b"blob"), (b"100755", b"blob")}:
            raise ValueError("Unsupported links or gitlinks")
        objects.add(oid.decode("ascii"))
    with target.open("xb") as output:
        subprocess.run(["git", "pack-objects", "--stdout", "--no-reuse-delta", "--threads=1"],
                       input=("\n".join(sorted(objects))+"\n").encode("ascii"), stdout=output, check=True)
    print("Single revision", revision, "objects", len(objects))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    snapshot(parser.parse_args().output)
