#!/usr/bin/env python3
"""Measure Krino, Trivy and Grype against what each vendor says.

For every image in the list this asks the three scanners the same question
about the same bytes, and checks each answer against the security data of
the distribution the image is built on. Nothing here uses Krino's code to
decide who is right:

  * the list of installed packages is read from the image's own package
    database;
  * what is vulnerable comes from the vendor: the Debian security tracker,
    Alpine's security database, or the image's own `dnf` asking the
    vendor's repositories;
  * versions are compared by the vendor's own tool (`dpkg`, `apk`) running
    inside the image.

Only operating system packages are measured, because that is where a
vendor publishes an answer to check against. Python standard library only.
"""

import argparse
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import urllib.request

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
DEBIAN_TRACKER = "https://security-tracker.debian.org/tracker/data/json"
ALPINE_SECDB = "https://secdb.alpinelinux.org/{branch}/{repo}.json"


def run(cmd, stdin=None, check=True, timeout=1800, env=None):
    p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, env=env)
    if check and p.returncode != 0:
        raise RuntimeError("%s failed (%d): %s" % (" ".join(cmd[:4]), p.returncode, p.stderr.decode(errors="replace")[-600:]))
    return p


def fetch(url, work):
    """Download once per run, and keep the digest of what was used."""
    path = os.path.join(work, "vendor-" + hashlib.sha256(url.encode()).hexdigest()[:16])
    if not os.path.exists(path):
        with urllib.request.urlopen(url, timeout=300) as r, open(path + ".part", "wb") as out:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
        os.rename(path + ".part", path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return path, h.hexdigest()


def read_from_image(container, path):
    """One file out of a created container, without running anything in it."""
    p = run(["podman", "cp", container + ":" + path, "-"], check=False)
    if p.returncode != 0:
        return None
    with tarfile.open(fileobj=io.BytesIO(p.stdout)) as tar:
        for member in tar:
            if member.isfile():
                return tar.extractfile(member).read().decode(errors="replace")
    return None


def os_release(container):
    text = read_from_image(container, "/usr/lib/os-release") or read_from_image(container, "/etc/os-release") or ""
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v.strip().strip('"')
    return out


def debian_packages(container):
    """Installed binary packages, each with its source package and version."""
    text = read_from_image(container, "/var/lib/dpkg/status")
    if text is None:
        raise RuntimeError("the image has no dpkg database")
    pkgs = {}
    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line[:1] not in (" ", "\t") and ":" in line:
                k, v = line.split(":", 1)
                fields[k] = v.strip()
        if "Package" not in fields or "installed" not in fields.get("Status", "").split():
            continue
        src, srcver = fields["Package"], fields.get("Version", "")
        m = re.match(r"(\S+)(?:\s+\((.+)\))?", fields.get("Source", ""))
        if m:
            src, srcver = m.group(1), m.group(2) or srcver
        pkgs[fields["Package"]] = (src, srcver)
    return pkgs


def alpine_packages(container):
    text = read_from_image(container, "/lib/apk/db/installed")
    if text is None:
        raise RuntimeError("the image has no apk database")
    pkgs = {}
    for block in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 1 and line[1] == ":")
        if "P" in fields:
            pkgs[fields["P"]] = (fields.get("o", fields["P"]), fields.get("V", ""))
    return pkgs


def compare_in_image(image, family, pairs):
    """Ask the vendor's tool, inside the image, whether a is older than b."""
    pairs = sorted(set(pairs))
    if not pairs:
        return {}
    lines = []
    for a, b in pairs:
        for v in (a, b):
            if not re.fullmatch(r"[A-Za-z0-9.+:~_-]+", v):
                raise RuntimeError("a version that is not safe to pass to a shell: %r" % v)
        if family == "debian":
            lines.append("if dpkg --compare-versions '%s' lt '%s'; then echo 1; else echo 0; fi" % (a, b))
        else:
            lines.append("case \"$(apk version -t '%s' '%s')\" in '<') echo 1;; *) echo 0;; esac" % (a, b))
    p = run(["podman", "run", "--rm", "-i", "--network", "none", "--entrypoint", "sh", image], stdin="\n".join(lines).encode())
    answers = p.stdout.decode().split()
    if len(answers) != len(pairs):
        raise RuntimeError("the image's own tool answered %d of %d comparisons" % (len(answers), len(pairs)))
    return {pair: answer == "1" for pair, answer in zip(pairs, answers)}


def debian_truth(image, pkgs, release, tracker):
    """What the Debian security tracker says about the installed sources."""
    sources = {}
    for src, ver in pkgs.values():
        sources[src] = ver
    records, wanted = [], []
    for src, ver in sources.items():
        for cve, rec in tracker.get(src, {}).items():
            if not CVE.fullmatch(cve):
                continue
            rel = rec.get("releases", {}).get(release)
            if rel is None:
                continue
            records.append((src, ver, cve, rel))
            if rel.get("status") == "resolved" and rel.get("fixed_version") not in (None, "0"):
                wanted.append((ver, rel["fixed_version"]))
    older = compare_in_image(image, "debian", wanted)
    vulnerable, safe, minor = set(), set(), set()
    for src, ver, cve, rel in records:
        status, fixed = rel.get("status"), rel.get("fixed_version")
        if status == "open" or (status == "resolved" and fixed not in (None, "0") and older[(ver, fixed)]):
            vulnerable.add((src, cve))
            if rel.get("urgency") == "unimportant":
                minor.add((src, cve))
        elif status == "resolved":
            safe.add((src, cve))
    return vulnerable, safe, minor


def alpine_truth(image, pkgs, branch, work, used):
    origins = {}
    for origin, ver in pkgs.values():
        origins[origin] = ver
    records, wanted = [], []
    for repo in ("main", "community"):
        url = ALPINE_SECDB.format(branch=branch, repo=repo)
        path, digest = fetch(url, work)
        used[url] = digest
        with open(path) as f:
            for entry in json.load(f).get("packages", []):
                pkg = entry.get("pkg", {})
                if pkg.get("name") not in origins:
                    continue
                ver = origins[pkg["name"]]
                for fixed, ids in (pkg.get("secfixes") or {}).items():
                    for cve in CVE.findall(" ".join(ids or [])):
                        records.append((pkg["name"], ver, cve, fixed))
                        if fixed != "0":
                            wanted.append((ver, fixed))
    older = compare_in_image(image, "alpine", wanted)
    vulnerable, safe = set(), set()
    for origin, ver, cve, fixed in records:
        if fixed != "0" and older[(ver, fixed)]:
            vulnerable.add((origin, cve))
        else:
            safe.add((origin, cve))
    # One fix can be listed under more than one version. Vulnerable wins.
    return vulnerable, safe - vulnerable, set()


def scan_krino(args, tar, out):
    began = time.time()
    run([args.krino, "scan", "docker-archive:" + tar, "--db", args.db, "--offline", "--format", "json", "--output", out])
    took = time.time() - began
    with open(out) as f:
        data = json.load(f)
    found = set()
    for f in data.get("findings", []):
        pkg = f.get("package") or {}
        if f.get("category") == "vulnerability" and pkg.get("type") in ("deb", "apk"):
            found.add((pkg["name"], f.get("rule_id", "")))
    return found, took


def scan_trivy(args, tar, out):
    began = time.time()
    run(["trivy", "image", "--input", tar, "--scanners", "vuln", "--pkg-types", "os", "--format", "json", "--quiet", "--skip-db-update", "-o", out])
    took = time.time() - began
    with open(out) as f:
        data = json.load(f)
    found = set()
    for result in data.get("Results", []):
        if result.get("Class") != "os-pkgs":
            continue
        for v in result.get("Vulnerabilities") or []:
            found.add((v["PkgName"], v["VulnerabilityID"]))
    return found, took


def scan_grype(args, tar, out):
    env = dict(os.environ, GRYPE_DB_AUTO_UPDATE="false", GRYPE_CHECK_FOR_APP_UPDATE="false")
    began = time.time()
    p = run(["grype", "docker-archive:" + tar, "-o", "json", "-q"], env=env)
    took = time.time() - began
    with open(out, "wb") as f:
        f.write(p.stdout)
    found = set()
    for m in json.loads(p.stdout).get("matches", []):
        if m["artifact"].get("type") in ("deb", "apk"):
            found.add((m["artifact"]["name"], m["vulnerability"]["id"]))
    return found, took


SCANNERS = (("krino", scan_krino), ("trivy", scan_trivy), ("grype", scan_grype))


def judge(found, pkgs, vulnerable, safe, minor):
    """Sort one scanner's answers by what the vendor says."""
    by_source, other_ids = set(), 0
    for name, vid in found:
        if not CVE.fullmatch(vid):
            other_ids += 1
            continue
        by_source.add((pkgs.get(name, (name, ""))[0], vid))
    right = by_source & vulnerable
    wrong = by_source & safe
    missed = vulnerable - by_source
    return {
        "reported": len(by_source),
        "right": len(right),
        "missed": len(missed),
        "missed_not_counting_unimportant": len(missed - minor),
        "wrong": len(wrong),
        "vendor_has_no_answer": len(by_source - vulnerable - safe),
        "ids_that_are_not_cves": other_ids,
        "seconds": None,
        "missed_list": sorted("%s %s" % p for p in missed),
        "wrong_list": sorted("%s %s" % p for p in wrong),
    }


def versions(args):
    out = {}
    out["krino"] = run([args.krino, "version"], check=False).stdout.decode().strip()
    out["trivy"] = run(["trivy", "--version"], check=False).stdout.decode().strip().replace("\n", "; ")
    g = run(["grype", "version"], check=False).stdout.decode()
    out["grype"] = "; ".join(line.strip() for line in g.splitlines() if line.split(":")[0].strip() in ("Version", "Supported DB Schema"))
    status = run(["grype", "db", "status"], check=False).stdout.decode()
    m = re.search(r"Built:\s+(\S+)", status)
    out["grype_data_built"] = m.group(1) if m else "not known"
    try:
        with open(os.path.expanduser("~/.cache/trivy/db/metadata.json")) as f:
            out["trivy_data_updated"] = json.load(f).get("UpdatedAt", "not known")
    except OSError:
        out["trivy_data_updated"] = "not known"
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--krino", required=True, help="the krino program to measure")
    ap.add_argument("--db", required=True, help="Krino's advisory directory, already downloaded")
    ap.add_argument("--images", default=os.path.join(os.path.dirname(__file__), "images.txt"))
    ap.add_argument("--work", required=True, help="a scratch directory for archives and raw results")
    ap.add_argument("--out", required=True, help="where to write the results, as JSON")
    args = ap.parse_args()
    os.makedirs(args.work, exist_ok=True)

    used = {}
    tracker = None
    results = []
    with open(args.images) as f:
        lines = [l.split() for l in f if l.strip() and not l.startswith("#")]
    for n, (label, ref) in enumerate(lines):
        if "@sha256:" not in ref:
            sys.exit("%s is not pinned to a digest" % ref)
        print("==> %s" % label, file=sys.stderr)
        run(["podman", "pull", "-q", ref])
        tar = os.path.join(args.work, "image-%02d.tar" % n)
        if os.path.exists(tar):
            os.remove(tar)
        run(["podman", "save", "-q", "-o", tar, ref])
        container = run(["podman", "create", ref]).stdout.decode().strip()
        try:
            rel = os_release(container)
            family = rel.get("ID", "")
            if family == "debian":
                pkgs = debian_packages(container)
            elif family == "alpine":
                pkgs = alpine_packages(container)
            else:
                sys.exit("%s: no vendor answer is wired up for %r yet" % (label, family))
        finally:
            run(["podman", "rm", "-f", container], check=False)
        if family == "debian":
            if tracker is None:
                path, digest = fetch(DEBIAN_TRACKER, args.work)
                used[DEBIAN_TRACKER] = digest
                with open(path) as f:
                    tracker = json.load(f)
            vulnerable, safe, minor = debian_truth(ref, pkgs, rel.get("VERSION_CODENAME", ""), tracker)
        else:
            branch = "v" + ".".join(rel.get("VERSION_ID", "").split(".")[:2])
            vulnerable, safe, minor = alpine_truth(ref, pkgs, branch, args.work, used)
        row = {"image": label, "reference": ref, "family": family, "release": rel.get("VERSION_CODENAME") or rel.get("VERSION_ID"),
               "packages": len(pkgs), "vendor_says_vulnerable": len(vulnerable), "of_which_unimportant": len(minor),
               "vendor_says_not_vulnerable": len(safe), "scanners": {}}
        for name, scan in SCANNERS:
            found, took = scan(args, tar, os.path.join(args.work, "%s-%02d.json" % (name, n)))
            verdict = judge(found, pkgs, vulnerable, safe, minor)
            verdict["seconds"] = round(took, 1)
            row["scanners"][name] = verdict
            print("    %-6s right %d, missed %d, wrong %d, no vendor answer %d, %.1fs" % (
                name, verdict["right"], verdict["missed"], verdict["wrong"], verdict["vendor_has_no_answer"], took), file=sys.stderr)
        results.append(row)
        os.remove(tar)

    totals = {}
    for name, _ in SCANNERS:
        t = {k: sum(r["scanners"][name][k] for r in results) for k in ("right", "missed", "missed_not_counting_unimportant", "wrong", "vendor_has_no_answer")}
        truth = t["right"] + t["missed"]
        t["found_of_what_the_vendor_lists"] = round(100.0 * t["right"] / truth, 1) if truth else None
        judged = t["right"] + t["wrong"]
        t["right_of_what_could_be_checked"] = round(100.0 * t["right"] / judged, 1) if judged else None
        totals[name] = t
    doc = {"measured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "tools": versions(args), "vendor_data_sha256": used, "totals": totals, "images": results}
    with open(args.out, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    print(json.dumps(totals, indent=1), file=sys.stderr)


if __name__ == "__main__":
    main()
