"""Compile or install an offline candidate. Never import the application."""
import base64
import json
from pathlib import Path
import signal
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from project_resolve import private_worker, read_job, require, resolve, stop, unique


def run(stream):
    require(len(sys.argv) == 1 and sys.flags.isolated and sys.dont_write_bytecode)
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(190)
    private_worker(require)
    raw = stream.read((8 << 20) + 1)
    require(len(raw) <= 8 << 20)
    request = json.loads(raw, object_pairs_hook=unique)
    require(set(request) == {"job_sha256", "sources", "entry"})
    pin = request["job_sha256"]
    sources = {path: base64.b64decode(data, validate=True)
               for path, data in request["sources"].items()}
    job = json.loads(read_job(pin), object_pairs_hook=unique)
    result = resolve(pin)
    if result["tool"] == "Maven":
        from java_build import build
    elif result["tool"] == "Gradle":
        from gradle_import import build
    else:
        require(result["tool"] in ("pip", "npm", "pnpm", "yarn"))
        from dependency_build import build
    files = build(sources, job, result, request["entry"])
    require(0 < len(files) <= 2048 and sum(map(len, files.values())) <= 24 << 20)
    read_job(pin)
    return {"resolution": result, "files": {path: base64.b64encode(data).decode("ascii")
                                             for path, data in files.items()}}


if __name__ == "__main__":
    try:
        json.dump(run(sys.stdin.buffer), sys.stdout, sort_keys=True, separators=(",", ":"))
    except Exception:
        sys.exit("Candidate construction held.")
