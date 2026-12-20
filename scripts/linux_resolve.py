"""Offline EL9 resolution only. Nothing in the input can authorize installation."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

MEDIA = Path("/input")
ROOT = MEDIA / "baseline"
HOLD = "Vendor support and distribution backports require matching repository evidence."


def require(condition):
    if not condition:
        raise ValueError("EL9 review mismatch")


def unique(items):
    data = dict(items)
    require(len(data) == len(items))
    return data


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def sha(raw):
    return sha256(raw).hexdigest()


def stamp(value):
    require(value.endswith("Z"))
    return datetime.fromisoformat(value[:-1] + "+00:00")


def permit(raw, pin, now):
    require(0 < len(raw) <= 32768 and sha(raw) == pin)
    job = decode(raw)
    require(set(job) == {"schema", "tenant", "platform", "family", "baseline", "issued",
                         "expires", "advisories", "hashes"})
    require(job["schema"] == "krino.el9-resolution/v1" and job["platform"] == "linux/amd64")
    require(job["family"] in ("rhel9", "ubi9") and re.fullmatch(r"sha256:[a-f0-9]{64}", job["baseline"]))
    require(re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", job["tenant"]))
    start, end = stamp(job["issued"]), stamp(job["expires"])
    require(start <= now < end <= start + timedelta(hours=24))
    advisories = job["advisories"]
    require(isinstance(advisories, dict) and 1 <= len(advisories) <= 32)
    for name, ident in advisories.items():
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,213}", name) and name != "FROM")
        require(re.fullmatch(r"RHSA-[0-9]{4}:[0-9]{4,8}", ident))
    files = {"vendor.asc", "rpmdb.sqlite", "review.json", "Containerfile", "updateinfo.xml"}
    files.update(f"{i}.rpm" for i in range(len(advisories)))
    require(files == set(job["hashes"]))
    require(all(re.fullmatch("[a-f0-9]{64}", h) for h in job["hashes"].values()))
    return job


def checked(path, digest, maximum, *, keep=False):
    # The external controller must first mount an immutable, read-only input.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= maximum and os.fstatvfs(f.fileno()).f_flag & os.ST_RDONLY)
        if keep:
            body = f.read(maximum + 1)
            require(len(body) == st.st_size and sha(body) == digest)
            return body
        total, value = 0, sha256()
        for piece in iter(lambda: f.read(65536), b""):
            total += len(piece)
            require(total <= maximum)
            value.update(piece)
        require(total == st.st_size and value.hexdigest() == digest)
        return total


def pins(review, recipe, advisories):
    require(review["kind"] == "linux" and review["tool"] in ("dnf", "microdnf"))
    require(review["holds"] == [HOLD] and not review.get("matches"))
    require(review["inputs"] == {"Containerfile": sha(recipe)})
    # These bytes are used for review replay only. They are never executed.
    lines = recipe.decode("ascii").removesuffix("\n").split("\n")
    require(len(lines) in (2, 3) and re.fullmatch(r"FROM [a-z0-9._:-]+/[a-z0-9._/-]+@sha256:[a-f0-9]{64}", lines[0]))
    if len(lines) == 3:
        require(re.fullmatch(r"USER [a-zA-Z0-9_][a-zA-Z0-9_.:-]*", lines[2]))
    command, manager, action, option, *args = lines[1].split(" ")
    require(command == "RUN" and manager == review["tool"] and option == "-y" and
            (action == "install" or (manager == "dnf" and action == "upgrade")))
    installed = {}
    require(1 <= len(args) <= 128)
    for arg in args:
        name, version, release = arg.rsplit("-", 2)
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,213}", name) and name not in installed)
        require(re.fullmatch(r"(?:[0-9]{1,8}:)?[A-Za-z0-9._+~^]+", version))
        require(re.fullmatch(r"[0-9][A-Za-z0-9._+~^]*\.el9(?:[_.][A-Za-z0-9._+~^]+)?", release))
        installed[name] = version + "-" + release
    change, = review["files"]
    require(change["name"] == "Containerfile" and change["sha256"] == sha(recipe))
    targets = review["targets"]
    require(set(targets) == set(advisories) and len(change["edits"]) == len(targets))
    seen = set()
    output = recipe
    limit = len(recipe)
    for edit in reversed(change["edits"]):
        at = edit["byte_offset"]
        old, new = edit["before"], edit["after"]
        for version in (old, new):
            require(0 < len(version) <= 128 and re.fullmatch(
                r"(?:[0-9]{1,8}:)?[A-Za-z0-9._+~^]+-[0-9][A-Za-z0-9._+~^]*\.el9(?:[_.][A-Za-z0-9._+~^]+)?", version))
        end = at + len(old)
        require(type(at) is int and 0 <= at < end <= limit and recipe[at:end] == old.encode())
        require(recipe[end:end+1] in (b"", b" ", b"\n"))
        require(edit["name"] == change["name"] and edit["sha256"] == change["sha256"])
        require(sha(recipe[:at] + new.encode() + recipe[end:]) == edit["candidate_sha256"])
        name, = [n for n in targets if recipe[:at].endswith(b" " + n.encode() + b"-")]
        require(name not in seen and targets[name] == [old, new] and old != new and installed[name] == old)
        seen.add(name)
        output = output[:at] + new.encode() + output[end:]
        limit = at
    require(sha(output) == change["candidate_sha256"])
    return targets, installed


def evr(epoch, version, release):
    return ("" if str(epoch) == "0" else str(epoch) + ":") + version + "-" + release


def canonical(pin):
    return pin[2:] if pin.startswith("0:") else pin


def notices(raw, job, targets):
    # Only the selected, already authenticated updateinfo subset is admitted.
    # Reject DTDs, entities, extra notices and conflicting builds.
    text = raw.decode("utf-8")
    require("<!" not in text and "\0" not in text)
    root = ET.fromstring(text)
    require(root.tag == "updates" and len(root) <= 32)
    index = {}
    for record in root:
        require(record.tag == "update" and record.get("type") == "security")
        identity, = record.findall("id")
        require(identity.text in job["advisories"].values() and identity.text not in index)
        index[identity.text] = record
    result = {}
    for i, name in enumerate(sorted(targets)):
        record = index[job["advisories"][name]]
        entry, = [p for p in record.findall("pkglist/collection/package")
                  if p.get("name") == name and p.get("arch") in ("x86_64", "noarch")]
        build = evr(entry.get("epoch", "0"), entry.get("version"), entry.get("release"))
        require(build == canonical(targets[name][1]))
        source = entry.get("src")
        require(re.fullmatch(r"[A-Za-z0-9_.+~^-]{1,240}\.src\.rpm", source))
        checksum, = entry.findall("sum")
        require(checksum.get("type") == "sha256" and checksum.text == job["hashes"][f"{i}.rpm"])
        result[name] = (entry.get("arch"), source)
    return result


def version(pkg):
    return str(pkg.epoch), pkg.version, pkg.release


def verify_transaction(transaction, existing, additions):
    # DNF can otherwise remove, replace or add packages through its solver.
    # Match complete sets, including counts and arches, independent of order.
    def rows(packages):
        return sorted((p.name, p.arch, version(p), p.sourcerpm) for p in packages)
    require(rows(transaction.install_set) == rows(additions))
    require(rows(transaction.remove_set) == rows(existing))


def signature_check(work, paths):
    keys = work / "keys"

    def run(binary, *args):
        return subprocess.run([binary, "--dbpath", str(keys), *args], check=True, timeout=15,
                              env={"LC_ALL": "C", "HOME": str(work), "PATH": "/usr/bin"},
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL).stdout.strip()

    run("/usr/bin/rpm", "--initdb")
    run("/usr/bin/rpmkeys", "--import", str(MEDIA / "vendor.asc"))
    for path in paths:
        require(run("/usr/bin/rpmkeys", "--checksig", path) ==
                path.encode() + b": digests signatures OK")


def resolve(job):
    import dnf
    import dnf.const
    import rpm

    require(dnf.const.VERSION.startswith("4.") and platform.machine() == "x86_64")
    require(os.statvfs(MEDIA).f_flag & os.ST_RDONLY)
    hashes = job["hashes"]
    db = rpm.expandMacro("%{_dbpath}")
    require(db in ("/var/lib/rpm", "/usr/lib/sysimage/rpm"))
    # The solver must see only the frozen RPMDB, no RPM configuration or
    # executable material from the image.
    directory = MEDIA
    for part in ["baseline", *db.strip("/").split("/")]:
        if directory != MEDIA:
            require(os.listdir(directory) == [part])
        directory = directory / part
        require(stat.S_ISDIR(directory.lstat().st_mode))
    require(os.listdir(directory) == ["rpmdb.sqlite"])
    checked(directory / "rpmdb.sqlite", hashes["rpmdb.sqlite"], 128 << 20)
    checked(MEDIA / "vendor.asc", hashes["vendor.asc"], 128 << 10)
    review = decode(checked(MEDIA / "review.json", hashes["review.json"], 128 << 10, keep=True))
    recipe = checked(MEDIA / "Containerfile", hashes["Containerfile"], 128 << 10, keep=True)
    targets, direct = pins(review, recipe, job["advisories"])
    described = notices(checked(MEDIA / "updateinfo.xml", hashes["updateinfo.xml"], 1 << 20, keep=True),
                        job, targets)
    paths = []
    total = 0
    for i in range(len(targets)):
        filename = f"{i}.rpm"
        total += checked(MEDIA / filename, hashes[filename], 128 << 20)
        require(total <= 256 << 20)
        paths.append(str(MEDIA / filename))
    with tempfile.TemporaryDirectory() as tmp, dnf.Base() as base:
        signature_check(Path(tmp), paths)
        base.conf.plugins = False
        base.conf.installroot = str(ROOT)
        base.conf.cachedir = tmp + "/cache"
        base.conf.logdir = tmp
        base.conf.persistdir = tmp + "/persist"
        base.conf.cacheonly = True
        base.conf.localpkg_gpgcheck = True
        base.conf.install_weak_deps = False
        base.fill_sack(load_system_repo=True, load_available_repos=False)
        previous = {}
        for name, pin in direct.items():
            installed, = base.sack.query().installed().filter(name=name)
            require(installed.arch in ("x86_64", "noarch") and evr(*version(installed)) == canonical(pin))
            previous[name] = installed
        additions = list(base.add_remote_rpms(paths, strict=True))
        require(sorted(p.name for p in additions) == sorted(targets))
        existing = []
        for new in additions:
            name = new.name
            old = previous[name]
            require(old.arch == new.arch and (new.arch, new.sourcerpm) == described[name])
            require([evr(*version(p)) for p in (old, new)] == [canonical(v) for v in targets[name]])
            require(rpm.labelCompare(version(new), version(old)) > 0)
            existing.append(old)
            base.package_install(new, strict=True)
        require(base.resolve(allow_erasing=False))
        verify_transaction(base.transaction, existing, additions)
        architectures = {p.name: p.arch for p in additions}
    return {"state": "resolution_only", "dnf": dnf.const.VERSION, "baseline": job["baseline"],
            "tenant": job["tenant"], "family": job["family"], "platform": job["platform"],
            "issued": job["issued"], "expires": job["expires"], "architectures": architectures,
            "review_sha256": hashes["review.json"], "source_sha256": sha(recipe),
            "candidate_recipe_sha256": review["files"][0]["candidate_sha256"],
            "targets": targets, "advisories": job["advisories"], "holds": review["holds"]}


if __name__ == "__main__":
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from node_isolation import private_worker
        sys.path.pop(0)
        private_worker(require)
        payload = sys.stdin.buffer.read(32769)
        require(len(sys.argv) == 2)
        request = permit(payload, sys.argv[1], datetime.now(timezone.utc))
        result = resolve(request)
        require(datetime.now(timezone.utc) < stamp(request["expires"]))
        print(json.dumps(dict(result, job_sha256=sha(payload)), sort_keys=True))
    except Exception:
        sys.exit("Offline EL9 resolution held. Check authorization, inputs and native runtime.")
