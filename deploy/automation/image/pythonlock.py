"""Wheel-only resolution for the public, signed two-file application trial."""
import json
import shutil
import re

from provider import DIGEST, WHEELS, hashed, pod, read, require, sha, unique, wheel

ACTION = "coordinated Python dependency update"
FILES = {"requirements.in": "requests", "requirements.txt": "certifi"}
VERSIONS = {"requests": ["2.32.3", "2.32.4"], "certifi": list(WHEELS)}
TRANSITIVE = {"charset-normalizer": "3.4.2", "idna": "3.10", "urllib3": "2.5.0"}
PINS = {
    **{wheel(k): v for k, v in WHEELS.items()},
    "requests-2.32.3-py3-none-any.whl": "70761cfe03c773ceb22aa2f671b4757976145175cdfca038c02654d061d6dcc6",
    "requests-2.32.4-py3-none-any.whl": "27babd3cda2a6d50b30443204ee89830707d396671944c998b5975b031ac2b2c",
    "charset_normalizer-3.4.2-py3-none-any.whl": "7f56930ab0abd1c45cd15be65cc741c28b1c9a34876ce8c17a2fa107810c0af0",
    "idna-3.10-py3-none-any.whl": "946d195a0d259cbba61165e88e65941f16e9b36ea6ddb97f00452bae8b1287d3",
    "urllib3-2.5.0-py3-none-any.whl": "e6b01673c0fa6a13e374b50871808eb3bf7046c4b125b216f6bf1cc604cff0dc",
}


def source_bytes(package, updated):
    return (package+"=="+VERSIONS[package][int(updated)]+"\n").encode()


def bindings(pin):
    require(DIGEST.fullmatch(pin), "invalid coordinated plan")
    return {**PINS, "python-plan.json": pin, **{f: sha(source_bytes(p, False)) for f,p in FILES.items()}}


def materialize(ctx, output, updated):
    # No path, argument or package name from the supplied plan is executed.
    plan = read(ctx/"python-plan.json", 8192)
    require(plan["direct"] == VERSIONS and len(plan["files"]) == len(FILES), "unexpected pin")
    for row, (name, package) in zip(plan["files"], FILES.items(), strict=True):
        src = ctx/name
        original = src.read_bytes()
        edit, = row["edits"]
        before, after = VERSIONS[package]
        require(original == source_bytes(package, False) and name == row["name"] == edit["name"]
                and row["sha256"] == edit["sha256"] == sha(original)
                and edit["before"] == before and edit["after"] == after
                and edit["byte_offset"] == len(package)+2, "wrong source or edit")
        candidate = original[:edit["byte_offset"]]+after.encode()+b"\n"
        require(candidate == source_bytes(package, True)
                and sha(candidate) == edit["candidate_sha256"] == row["candidate_sha256"], "wrong candidate")
        if updated:
            src.unlink()
            src.write_bytes(candidate)
            src.chmod(0o444)
        shutil.copyfile(src, output/name)
    shutil.copyfile(ctx/"python-plan.json", output/"python-plan.json")


PROJECT = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
RELEASE = re.compile(r"[0-9]{1,9}(?:[.][0-9]{1,9}){1,2}")


def check_graph(direct, transitive, pins):
    """All inputs are supplied by the verified job, never the pip report."""
    require(0 < len(direct) <= 64 and not direct.keys() & transitive.keys()
            and len(direct)+len(transitive) <= 64 and 0 < len(pins) <= 128,
            "invalid dependency roles or size")
    for name, version in {**direct, **transitive}.items():
        require(len(name) <= 96 and PROJECT.fullmatch(name) and RELEASE.fullmatch(version),
                "unsupported wheel coordinate")
        filename = name.replace("-", "_")+"-"+version+"-py3-none-any.whl"
        require(DIGEST.fullmatch(pins.get(filename, "")), "missing wheel pin")


def checked_lock(report, direct, transitive, pins):
    """Require the complete approved graph, including unchanged transitives."""
    check_graph(direct, transitive, pins)
    expected = {**transitive, **direct}
    rows = {}
    require(report["version"] == "1" and len(report["install"]) == len(expected), "unexpected resolution")
    for item in report["install"]:
        meta = item["metadata"]
        package, version = re.sub(r"[-_.]+", "-", meta["name"].lower()), meta["version"]
        require(package not in rows and expected.get(package) == version
                and item["requested"] is (package in direct)
                and item.get("is_yanked", False) is False and item.get("is_direct", False) is False,
                "unexpected dependency")
        filename = package.replace("-", "_")+"-"+version+"-py3-none-any.whl"
        dl = item["download_info"]
        require(dl["url"] == "file:///approved/"+filename
                and dl["archive_info"]["hashes"]["sha256"] == pins[filename], "unapproved wheel")
        rows[package] = package+"=="+version+" --hash=sha256:"+pins[filename]+"\n"
    lock = "".join(rows[name] for name in sorted(rows)).encode()
    require(len(lock) <= 8192, "lock too large for review")
    return lock


def lock_bytes(report, updated):
    return checked_lock(report, {p: v[int(updated)] for p,v in VERSIONS.items()}, TRANSITIVE, PINS)


def resolve_graph(ctx, base, direct, transitive, pins):
    """Run pip only on canonical pins reconstructed from the authorized graph.

    ctx is the worker's fresh, private build context. Neither option lines nor
    project paths from source files reach pip. The solver must reproduce the
    approved closure without being handed transitive constraints.
    """
    check_graph(direct, transitive, pins)
    require({p.name for p in ctx.glob("*.whl")} == set(pins), "unexpected wheelhouse")
    size = 0
    for filename,pin in pins.items():
        require(re.fullmatch(r"[a-z0-9_]+-[0-9.]+-py3-none-any[.]whl",filename)
                and hashed(ctx/filename, 16 << 20) == pin, "unapproved wheelhouse")
        size += (ctx/filename).stat().st_size
        require(size <= 64 << 20, "wheelhouse quota exceeded")
    # Keep network, package build hooks, system packages and host pip out.
    raw = pod("run", "--rm", "--network=none", "--pull=never", "--read-only",
              "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=48",
              "--memory=256m", "--cpus=1", "--timeout=40", "--tmpfs=/tmp:rw,size=32m,noexec,nosuid,nodev",
              "--volume="+str(ctx)+":/approved:ro,nosuid,nodev,noexec,Z", "--entrypoint=python3", base,
              "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check", "install", "-q",
              "--dry-run", "--report", "-", "--ignore-installed", "--no-cache-dir", "--no-index",
              "--only-binary=:all:", "--find-links=/approved", *(name+"=="+direct[name] for name in sorted(direct)))
    return checked_lock(json.loads(raw, object_pairs_hook=unique),direct,transitive,pins)


def resolve(ctx, output, base, updated):
    materialize(ctx, output, updated)
    direct = {p: v[int(updated)] for p,v in VERSIONS.items()}
    lock = resolve_graph(ctx, base, direct, TRANSITIVE, PINS)
    (ctx/"requirements.lock").write_bytes(lock)
    (output/"requirements.lock").write_bytes(lock)
    return sha(lock)


def check_client(image, updated):
    # Exercise only the closed application in a normal unprivileged test
    # container. Prepare a request without sending it or resolving any host.
    program = """import certifi,requests,ssl,json
from importlib.metadata import distributions
from hashlib import sha256
from pathlib import Path
import re,requests.utils
ssl.create_default_context(cafile=certifi.where())
r=requests.Request('POST','https://example.invalid/v1',json={'amount':17}).prepare()
assert r.headers['Content-Type']=='application/json' and json.loads(r.body)=={'amount':17}
packages={}
for dist in distributions():
    name=re.sub(r"[-_.]+","-",dist.metadata["name"].lower())
    if name in ("requests","certifi","charset-normalizer","idna","urllib3"):
        if name in packages: raise ValueError("ambiguous runtime distribution")
        packages[name]=dist.version
pem=Path(certifi.where()).read_bytes()
roots={sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest() for block in
       re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",pem.decode("ascii"),re.S)}
withdrawn={"9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
           "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"}
print(json.dumps({"installed_python":packages,"bundle_sha256":sha256(pem).hexdigest(),
    "requests_utils_sha256":sha256(Path(requests.utils.__file__).read_bytes()).hexdigest(),
    "withdrawn_roots":sorted(roots & withdrawn)},sort_keys=True))"""
    result = pod("run", "--rm", "--pull=never", "--network=none", "--read-only",
                 "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=48",
                 "--memory=192m", "--cpus=1", "--user=65532:65532", "--timeout=20",
                 "--entrypoint=python3", image, "-IB", "-c", program)
    require(len(result) <= 2048, "invalid runtime evidence")
    observed = json.loads(result, object_pairs_hook=unique)
    expected = {**TRANSITIVE, **{name:pair[int(updated)] for name,pair in VERSIONS.items()}}
    require(observed["installed_python"]==expected and len(observed["withdrawn_roots"])==(0 if updated else 2), "installed dependency drift")
    return observed
