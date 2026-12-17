"""Review and stage the two pinned data archives for the closed regression."""
import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import urllib.request

LOCK = Path(__file__).resolve().parents[1] / "internal/advisoryfixture/feeds.json"
MIRROR = "https://mirror.gcr.io/v2/aquasec/trivy-db/"
ANCHORE = "https://grype.anchore.io/databases/v6/"
LIMITS = {"trivy": 160000000, "grype": 230000000}
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def require(ok):
    if not ok:
        raise ValueError("feed verification failed")


def decode(raw):
    def unique(items):
        require(len(items) == len(dict(items)))
        return dict(items)
    require(len(raw) <= 65536)
    return json.loads(raw, object_pairs_hook=unique)


def timestamp(value):
    require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z", value))
    return dt.datetime.fromisoformat(value)


def validate(pins, now, prior=None):
    require(set(pins) == set(LIMITS))
    t, g = pins["trivy"], pins["grype"]
    require(set(t) == {"archive", "metadata", "bytes", "updated", "expires"})
    require(set(g) == {"archive", "file", "updated"})
    for digest in [t["archive"], t["metadata"], g["archive"]]:
        require(re.fullmatch("[a-f0-9]{64}", digest))
    require(type(t["bytes"]) is int and 0 < t["bytes"] <= LIMITS["trivy"])
    require(re.fullmatch(r"vulnerability-db_v6\.1\.10_[0-9T:Z-]{20}_[0-9]+\.tar\.zst", g["file"]))
    built = timestamp(t["updated"])
    require(built <= now < timestamp(t["expires"]) <= built + dt.timedelta(days=1))
    require(timestamp(g["updated"]) <= now < timestamp(g["updated"]) + dt.timedelta(days=5))
    if prior:
        for key in LIMITS:
            new, old = pins[key], prior[key]
            if old != new:
                require(timestamp(new["updated"]) > timestamp(old["updated"]))
                require(new["archive"] != old["archive"])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def metadata(url, headers=None):
    # No user-controlled URLs, bearer forwarding, ambient registry auth or cookies.
    req = urllib.request.Request(url, headers={"User-Agent": "Krino-feed-review/1.0", **(headers or {})})
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=30) as r:
        require(r.status == 200)
        return decode(r.read(65537))


def layer(doc):
    require(doc["schemaVersion"] == 2 and doc["mediaType"] == MANIFEST)
    require(doc["artifactType"] == "application/vnd.aquasec.trivy.config.v1+json")
    item, = doc["layers"]
    require(item["mediaType"] == "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip")
    require(re.fullmatch("sha256:[a-f0-9]{64}", item["digest"]))
    require(type(item["size"]) is int and 0 < item["size"] <= LIMITS["trivy"])
    return item["digest"][7:], item["size"]


def inspect_trivy(path):
    # Only two ordinary tar members. Reject extended headers, duplicate
    # members, links, sparse data and excess expansion before allocation.
    sizes = {"metadata.json": 4096, "trivy.db": 3 << 30}
    with gzip.open(path, "rb") as src:
        while sizes:
            h = tarfile.TarInfo.frombuf(src.read(512), "utf-8", "strict")
            require(h.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and h.name in sizes)
            require(0 < h.size <= sizes.pop(h.name))
            if h.name == "metadata.json":
                raw = src.read(h.size)
                require(len(raw) == h.size)
            else:
                left = h.size
                while left:
                    block = src.read(min(1 << 20, left))
                    require(block)
                    left -= len(block)
            require(src.read(-h.size % 512) == bytes(-h.size % 512))
        end = src.read(65537)
        require(1024 <= len(end) <= 65536 and not any(end))
    doc = decode(raw)
    require(doc["Version"] == 2)
    return {"metadata": hashlib.sha256(raw).hexdigest(),
            "updated": doc["UpdatedAt"], "expires": doc["NextUpdate"]}


def verify(path, expected, limit, exact=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid())
        require(stat.S_IMODE(st.st_mode) == 0o400 and 0 < st.st_size <= limit)
        require(exact is None or exact == st.st_size)
        require(hashlib.file_digest(f, "sha256").hexdigest() == expected)


def stage(root, key, pin):
    """Publish once by content hash. Verify even an existing cache hit."""
    root.mkdir(mode=0o700, exist_ok=True)
    st = root.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700)
    digest = pin["archive"]
    require(re.fullmatch("[a-f0-9]{64}", digest))
    suffix = ".tar.gz" if key == "trivy" else ".tar.zst"
    path = root / (digest + suffix)
    limit = LIMITS[key]
    if not os.path.lexists(path):
        url = MIRROR + "blobs/sha256:" + digest if key == "trivy" else ANCHORE + pin["file"]
        with tempfile.NamedTemporaryFile(dir=root, delete=False) as tmp:
            name = Path(tmp.name)
        try:
            subprocess.run(["curl", "-q", "--fail", "--silent", "--location",
                            "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "4",
                            "--max-time", "360", "--retry", "2", "--max-filesize", str(limit),
                            "--output", str(name), url], check=True, timeout=780)
            name.chmod(0o400)
            verify(name, digest, limit, pin.get("bytes"))
            with name.open("rb") as f:
                os.fsync(f.fileno())
            os.replace(name, path)
            fd = os.open(root, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            name.unlink(missing_ok=True)
    verify(path, digest, limit, pin.get("bytes"))
    return path


def propose_trivy(root):
    token = metadata("https://ghcr.io/token?service=ghcr.io&scope=repository:aquasecurity/trivy-db:pull")["token"]
    headers = {"Accept": MANIFEST}
    origin = metadata("https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2",
                      {**headers, "Authorization": "Bearer " + token})
    digest, size = layer(origin)
    require((digest, size) == layer(metadata(MIRROR + "manifests/2", headers)))
    t = {"archive": digest, "bytes": size}
    t.update(inspect_trivy(stage(root, "trivy", t)))
    return t


def propose_grype():
    listing = metadata(ANCHORE + "latest.json")
    require(listing["status"] == "active" and listing["schemaVersion"] == "v6.1.10")
    require(listing["checksum"].startswith("sha256:"))
    return {"archive": listing["checksum"][7:], "file": listing["path"], "updated": listing["built"]}


def propose(root, prior, renew=None):
    # Full manual review by default. A scheduled review renews only due pins.
    # Retained archives must pass the same byte and freshness checks.
    if renew is None:
        renew = set(LIMITS)
    require(renew and renew <= set(LIMITS))
    pins = dict(prior)
    if "trivy" in renew:
        pins["trivy"] = propose_trivy(root)
    if "grype" in renew:
        pins["grype"] = propose_grype()
    validate(pins, dt.datetime.now(dt.UTC), prior)
    if "trivy" not in renew:
        check_embedded(stage(root, "trivy", pins["trivy"]), pins["trivy"])
    stage(root, "grype", pins["grype"])
    validate(pins, dt.datetime.now(dt.UTC), prior)
    return pins


def check_promotion(pins):
    # CI checks the proposed merge tree against the first parent (base).
    # The one allowed pre-lock parent is the actual PR #10 merge.
    base = subprocess.check_output(["git", "rev-parse", "HEAD^1"], text=True).strip()
    if base == "ada2d4873dde046662dc3ef333c3783e41460bee":
        prior = None
        require(timestamp(pins["trivy"]["updated"]) > timestamp("2026-12-12T07:06:32Z"))
        require(timestamp(pins["grype"]["updated"]) > timestamp("2026-12-12T06:22:59Z") or
                (pins["grype"]["updated"] == "2026-12-12T06:22:59Z" and
                 pins["grype"]["archive"] == "2d4bbda8d937495a62940a73ccc7a7f960424fa2067ca081289f533424c5fddf"))
    else:
        prior = decode(subprocess.check_output(
            ["git", "show", base + ":internal/advisoryfixture/feeds.json"]))
    validate(pins, dt.datetime.now(dt.UTC), prior)


def check_embedded(path, pin):
    # A fresh lock timestamp cannot extend a database's own lifetime.
    embedded = inspect_trivy(path)
    require(embedded == {name: pin[name] for name in ("metadata", "updated", "expires")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["propose", "stage"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--check-parent", action="store_true")
    args = parser.parse_args()
    prior = decode(LOCK.read_bytes())
    if args.check_parent:
        check_promotion(prior)
    if args.mode == "propose":
        print(json.dumps(propose(args.directory, prior), indent=2))
    else:
        validate(prior, dt.datetime.now(dt.UTC))
        for key in LIMITS:
            path = stage(args.directory, key, prior[key])
            if key == "trivy":
                check_embedded(path, prior[key])
            print(path.name)
        validate(prior, dt.datetime.now(dt.UTC))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Feed unavailable, stale, changed or invalid. Review pins and snapshot storage.") from None
