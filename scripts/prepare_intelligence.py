"""Stage public CVE records for independent review. Never signs or activates data."""
import argparse
import base64
import datetime
import hashlib
import http.client
import json
import os
import pathlib
import re
import stat
import tempfile
import time
import urllib.request

ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
LIMIT = 1 << 20


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(host, path):
    # Fixed HTTPS origins only. Respect the administrator's HTTPS proxy.
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request("https://" + host + path, headers={"Accept": "application/json"})
    with opener.open(request, timeout=15) as response:
        data = response.read(LIMIT + 1)
        if response.status != 200 or len(data) > LIMIT:
            raise ValueError("source unavailable or too large")
        return data


def retrieve(cve, nvd=False):
    _, year, seq = cve.split("-")
    path = f"/CVEProject/cvelistV5/main/cves/{year}/{seq[:-3]}xxx/{cve}.json"
    for source, uri in (("cveawg.mitre.org", "/api/cve/" + cve),
                        ("raw.githubusercontent.com", path)):
        try:
            raw = get(source, uri)
            meta = json.loads(raw)["cveMetadata"]
            if meta["cveId"] != cve or meta["state"] != "PUBLISHED":
                raise SystemExit("Rejected record for " + cve)
            break
        except (OSError, ValueError, http.client.HTTPException):
            continue
    else:
        raise SystemExit("No record for " + cve)
    entry = {"source": source, "record": base64.b64encode(raw).decode()}
    if nvd:
        entry["nvd"] = nvd_record(cve)
    return entry


def nvd_record(cve):
    data = get("services.nvd.nist.gov", "/rest/json/cves/2.0?cveId=" + cve)
    time.sleep(6.1)
    return base64.b64encode(data).decode()


def ubuntu_record(cve):
    if not ID.fullmatch(cve):
        raise SystemExit("Invalid public identifier")
    name = "UBUNTU-" + cve
    data = get("api.osv.dev", "/v1/vulns/" + name)
    doc = json.loads(data)
    if doc.get("id") != name or doc.get("upstream") != [cve] or doc.get("aliases"):
        raise SystemExit("Wrong Ubuntu source identity")
    return base64.b64encode(data).decode()


def supplement(entry, cve, debian, github):
    """Only approved public identifiers can leave this staging host."""
    if debian:
        name = "DEBIAN-" + cve
        data = get("api.osv.dev", "/v1/vulns/" + name)
        if json.loads(data)["id"] != name:
            raise SystemExit("Wrong Debian source identity")
        entry["debian_osv"] = base64.b64encode(data).decode()
    if github:
        data = get("api.github.com", "/advisories?cve_id=" + cve)
        items = json.loads(data)
        if not isinstance(items, list) or not 1 <= len(items) <= 8:
            raise SystemExit("Missing or ambiguous GitHub coverage for " + cve)
        entry["github"] = base64.b64encode(data).decode()
        entry["github_osv"] = []
        for item in items:
            name = item["ghsa_id"]
            if (not re.fullmatch(r"GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}", name)
                    or item["cve_id"] != cve or item.get("withdrawn_at") or item["type"] != "reviewed"):
                raise SystemExit("Unapproved GitHub advisory")
            data = get("api.osv.dev", "/v1/vulns/" + name)
            doc = json.loads(data)
            if doc["id"] != name or cve not in doc["aliases"] or doc.get("withdrawn"):
                raise SystemExit("Inconsistent OSV alias")
            entry["github_osv"].append(base64.b64encode(data).decode())


def approved(directory, digest):
    """Re-fetch only an independently pinned public research scope.

    No shell, application database, report input or source-provided URLs.
    Parse the complete scope before the first request. A failed source
    blocks the whole replacement. The result still needs signed review.
    """
    if not directory or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("missing approval")
    root = private_root(directory)
    path = root / (digest + ".pending")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as prior:
        st = os.fstat(prior.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.geteuid()
                or not 0 < st.st_size <= 16 << 20):
            raise ValueError("invalid prior")
        raw = prior.read(st.st_size + 1)
    if len(raw) != st.st_size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("substituted prior")
    doc = json.loads(raw)
    entries = doc["entries"]
    if doc["schema"] != "krino.research/v1" or not isinstance(entries, list) or not 1 <= len(entries) <= 256:
        raise ValueError("invalid scope")
    scope = {}
    for entry in entries:
        if (set(entry) - {"record", "source", "nvd", "github", "github_osv", "debian_osv", "ubuntu_osv"}
                or entry["source"] not in ("cveawg.mitre.org", "raw.githubusercontent.com")
                or ("github" in entry) != ("github_osv" in entry)):
            raise ValueError("unsupported source")
        meta = json.loads(base64.b64decode(entry["record"], validate=True))["cveMetadata"]
        cve = meta["cveId"]
        if meta["state"] != "PUBLISHED" or not ID.fullmatch(cve) or cve in scope:
            raise ValueError("invalid identifier")
        scope[cve] = ("nvd" in entry, "debian_osv" in entry, "github" in entry, "ubuntu_osv" in entry)
    return doc, scope


def renew(directory, digest, *, due_hours=None):
    doc, scope = approved(directory, digest)
    if due_hours is not None:
        now = datetime.datetime.now(datetime.timezone.utc)
        issued = datetime.datetime.fromisoformat(doc["retrieved"])
        expires = datetime.datetime.fromisoformat(doc["expires"])
        if (not 1 <= due_hours <= 24 or not issued.tzinfo or not expires.tzinfo
                or issued > now or not issued < expires <= issued + datetime.timedelta(days=1)):
            raise ValueError("invalid renewal window")
        if expires > now + datetime.timedelta(hours=due_hours):
            return None
    return prepare(sorted(scope), scope=scope)


def scheduled(directory, digest, hours, *, clock=None):
    """One connected staging tick. Keep the signed-review path separate."""
    import fcntl
    if len(hours) == 4:
        hours = [*hours, hours[2]]
    if len(hours) != 5 or any(type(h) is not int or not 1 <= h <= 23 for h in hours):
        raise ValueError("invalid intervals")
    root = private_root(directory)
    _, scope = approved(directory, digest)
    # Serialize ticks for this private publisher directory. No state or
    # caller-supplied identifier can add a source to the original request.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _tick(root, digest, scope, hours, clock or (lambda: datetime.datetime.now(datetime.timezone.utc)))
    finally:
        os.close(fd)


def _tick(root, digest, scope, hours, clock):
    cursor = root / (digest + ".cursor")
    now = clock()
    last = {}
    records = {}
    sources = ("cve", "nvd", "debian", "github", "ubuntu")
    enabled = {s for flags in scope.values() for s, on in zip(sources, (True, *flags)) if on}
    try:
        state = os.open(cursor, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        pass
    else:
        with os.fdopen(state, "rb") as f:
            st = os.fstat(f.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.geteuid()
                    or st.st_size > 1024):
                raise ValueError("unsafe cursor")
            cached = json.loads(f.read(1025))
        prior, previous = approved(root, cached["pending"])
        if previous != scope or cached["scope"] != digest or set(cached["times"]) != enabled:
            raise ValueError("changed scope")
        last = {src: datetime.datetime.fromisoformat(ts) for src, ts in cached["times"].items()}
        if (max(last.values()) > now or max(last.values()).isoformat() != prior["retrieved"]
                or (min(last.values()) + datetime.timedelta(days=1)).isoformat() != prior["expires"]):
            raise ValueError("invalid retrieval history")
        records = dict(zip(previous, prior["entries"]))
    due = {s for s, h in zip(sources, hours) if s in enabled and
           (s not in last or now >= last[s] + datetime.timedelta(hours=h))}
    if not due:
        return None
    size = 0
    entries = []
    for cve, (nvd, debian, github, ubuntu) in sorted(scope.items()):
        entry = dict(records.get(cve, {}))
        if "cve" in due:
            entry.update(retrieve(cve, nvd and "nvd" in due))
        elif nvd and "nvd" in due:
            entry["nvd"] = nvd_record(cve)
        supplement(entry, cve, debian and "debian" in due, github and "github" in due)
        if ubuntu and "ubuntu" in due:
            entry["ubuntu_osv"] = ubuntu_record(cve)
        size += len(json.dumps(entry))
        if size > 15 << 20:
            raise ValueError("scope too large")
        entries.append(entry)
    last.update(dict.fromkeys(due, now))
    deadline = min(last.values()) + datetime.timedelta(days=1)
    if clock() >= deadline:
        raise ValueError("refresh exceeded freshness window")
    pin = stage(root, {"schema": "krino.research/v1", "retrieved": now.isoformat(),
                       "expires": deadline.isoformat(), "entries": entries})
    with tempfile.NamedTemporaryFile(dir=root, mode="w", delete=False) as tmp:
        try:
            json.dump({"pending": pin, "scope": digest, "times": {s: t.isoformat() for s, t in last.items()}}, tmp)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, cursor)
        finally:
            pathlib.Path(tmp.name).unlink(missing_ok=True)
    return pin



def prepare(ids, nvd=False, debian=(), github=(), *, scope=None, ubuntu=()):
    if not set(debian).union(github, ubuntu).issubset(ids):
        raise SystemExit("Supplemental records must belong to the approved public list")
    if not 1 <= len(ids) <= 256 or any(not ID.fullmatch(x) for x in ids):
        raise SystemExit("Supply 1 to 256 approved public CVE IDs")
    at = datetime.datetime.now(datetime.timezone.utc)
    entries = []
    size = 0
    for cve in sorted(set(ids)):
        include_nvd, osv, gh, ub = scope[cve] if scope else (nvd, cve in debian, cve in github, cve in ubuntu)
        record = retrieve(cve, include_nvd)
        supplement(record, cve, osv, gh)
        if ub:
            record["ubuntu_osv"] = ubuntu_record(cve)
        size += len(json.dumps(record))
        if size > 15 << 20:
            raise SystemExit("Reduce the approved set")
        entries.append(record)
    return {"schema": "krino.research/v1", "retrieved": at.isoformat(),
            "expires": (at + datetime.timedelta(hours=24)).isoformat(), "entries": entries}


def private_root(directory):
    root = pathlib.Path(directory)
    if not root.is_absolute() or root.is_symlink() or root.stat().st_mode & 0o077 or root.stat().st_uid != os.geteuid():
        raise SystemExit("Use an absolute private staging directory owned by this account")
    return root


def stage(directory, result):
    """Publish one complete pending file without overwriting prior review material."""
    root = private_root(directory)
    data = (json.dumps(result) + "\n").encode()
    digest = hashlib.sha256(data).hexdigest()
    with tempfile.NamedTemporaryFile(dir=root) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, root / (digest + ".pending"))
    return digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public_ids", nargs="*")
    parser.add_argument("--renew-from", metavar="PUBLIC_SCOPE_SHA256")
    parser.add_argument("--if-due-hours", type=int, metavar="1..24",
                        help="renew the approved public scope only within this many hours of expiry")
    parser.add_argument("--schedule-hours", type=int, nargs="+", metavar="HOURS",
                        help="intervals of 1 to 23 hours for CVE NVD DEBIAN GITHUB [UBUNTU]")
    parser.add_argument("--nvd", action="store_true")
    parser.add_argument("--debian", action="append", default=[], metavar="CVE")
    parser.add_argument("--ubuntu", action="append", default=[], metavar="CVE")
    parser.add_argument("--github", action="append", default=[], metavar="CVE")
    parser.add_argument("--stage-dir", help="write a private pending file for independent review")
    args = parser.parse_args()
    try:
        if args.renew_from is not None:
            if args.public_ids or args.nvd or args.debian or args.github or args.ubuntu:
                parser.error("A renewal cannot override the approved sources")
            if args.schedule_hours is not None:
                if args.if_due_hours is not None:
                    parser.error("Choose one schedule")
                print(scheduled(args.stage_dir, args.renew_from, args.schedule_hours) or "No public research renewal due")
                raise SystemExit(0)
            result = renew(args.stage_dir, args.renew_from, due_hours=args.if_due_hours)
            if result is None:
                print("No public research renewal due")
                raise SystemExit(0)
        else:
            if args.if_due_hours is not None or args.schedule_hours is not None:
                parser.error("Use scheduling with a pinned public scope")
            result = prepare(args.public_ids, args.nvd, args.debian, args.github, ubuntu=args.ubuntu)
        print(stage(args.stage_dir, result) if args.stage_dir else json.dumps(result))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, http.client.HTTPException):
        raise SystemExit("Staging failed. Check public source availability, formats and staging directory.") from None
