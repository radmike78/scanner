"""Wheel-only resolution for the public, signed two-file application trial."""
import json
import shutil


from provider import DIGEST, WHEELS, pod, read, require, sha, unique, wheel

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


def lock_bytes(report, updated):
    expected = {**TRANSITIVE, **{p: v[int(updated)] for p,v in VERSIONS.items()}}
    rows = {}
    require(report["version"] == "1" and len(report["install"]) == len(expected), "unexpected resolution")
    for item in report["install"]:
        meta = item["metadata"]
        package, version = meta["name"].lower(), meta["version"]
        require(package not in rows and expected.get(package) == version
                and item["requested"] == (package in VERSIONS), "unexpected dependency")
        filename = package.replace("-", "_")+"-"+version+"-py3-none-any.whl"
        dl = item["download_info"]
        require(dl["url"] == "file:///approved/"+filename
                and dl["archive_info"]["hashes"]["sha256"] == PINS[filename], "unapproved wheel")
        rows[package] = package+"=="+version+" --hash=sha256:"+PINS[filename]+"\n"
    return "".join(rows[name] for name in sorted(rows)).encode()


def resolve(ctx, output, base, updated):
    materialize(ctx, output, updated)
    # This private staging directory contains only verified public fixture
    # inputs. No build scripts, ambient indexes, host Python or socket.
    raw = pod("run", "--rm", "--network=none", "--pull=never", "--read-only",
              "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=48",
              "--memory=256m", "--cpus=1", "--timeout=40", "--tmpfs=/tmp:rw,size=32m,noexec,nosuid,nodev",
              "--volume="+str(ctx)+":/approved:ro,nosuid,nodev,noexec,Z", "--entrypoint=python3", base,
              "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check", "install", "-q",
              "--dry-run", "--report", "-", "--ignore-installed", "--no-cache-dir", "--no-index",
              "--only-binary=:all:", "--find-links=/approved", "-r", "/approved/requirements.in",
              "-r", "/approved/requirements.txt")
    lock = lock_bytes(json.loads(raw, object_pairs_hook=unique), updated)
    (ctx/"requirements.lock").write_bytes(lock)
    (output/"requirements.lock").write_bytes(lock)
    return sha(lock)


def check_client(image, updated):
    # Exercise only the closed application in a normal unprivileged test
    # container. Prepare a request without sending it or resolving any host.
    program = """import certifi,requests,ssl,json
from importlib.metadata import version
ssl.create_default_context(cafile=certifi.where())
r=requests.Request('POST','https://example.invalid/v1',json={'amount':17}).prepare()
assert r.headers['Content-Type']=='application/json' and json.loads(r.body)=={'amount':17}
print(version("requests"),version("certifi"))"""
    result = pod("run", "--rm", "--pull=never", "--network=none", "--read-only",
                 "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=48",
                 "--memory=192m", "--cpus=1", "--user=65532:65532", "--timeout=20",
                 "--entrypoint=python3", image, "-IB", "-c", program)
    return result.decode().split() == [VERSIONS[name][int(updated)] for name in FILES.values()]
