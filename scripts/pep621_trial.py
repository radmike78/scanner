"""Closed, network-denied runtime exercise with Krino's seven pinned pure wheels."""
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pep621
from pep621 import pythonlock, sha, unique
from node_isolation import private_worker
sys.path.pop(0)


def require(value):
    if not value:
        raise ValueError("controlled Python trial mismatch")


def encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


SOURCE = b'[project]\nname="shop"\nversion="1"\ndependencies=["requests==2.32.3"]\n'
EXPECTED = [500, 525, 0, 5]
APP_PINS = ("5828635ca8bec6766f27d540582ef2e4af527d88dda4eb499c506c262ca7cc83",
            "d8b136540251e13eabfeb0fc57b0cfd81d025d3cd0929534eaaab4e06f956e41")
SOURCE_PINS = ("c7bb8873f6d57a3e809c8e4894acc850edd13dfea8a6fe02acf2d7cf15201664",
               "26d2110c56f38ccc0b4f44f5e32c29e763cd1a7ece36d5da7234f5cc20cc9fd8")
WITHDRAWN = ["86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
             "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a"]
# No package installation hooks, site configuration or customer application.
# Runtime outputs exercise request construction and local certificate loading.
APP = b"""import sys
from pathlib import Path
from importlib.metadata import distributions
from hashlib import sha256
import ssl,re,json
site = Path("packages").resolve()
sys.path.insert(0,str(site))
import requests, certifi, requests.utils, urllib3, idna, charset_normalizer
for module in (requests,certifi,urllib3,idna,charset_normalizer):
    if not Path(module.__file__).resolve().is_relative_to(site):
        raise ValueError("unexpected package")
installed={}
for package in distributions(path=[str(site)]):
    name=re.sub(r"[-_.]+","-",package.metadata["Name"].lower())
    if name in installed:
        raise ValueError("duplicate")
    installed[name]=package.version
ctx=ssl.create_default_context(cafile=certifi.where())
if not ctx.check_hostname or ctx.verify_mode != ssl.CERT_REQUIRED:
    raise ValueError("TLS configuration")
bundle=Path(certifi.where()).read_bytes()
roots={sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest() for block in
       re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",bundle.decode("ascii"),re.S)}
results=[]
for value,count in [(125,4),(75,7),(0,2),(5,1)]:
    amount=value*count
    req=requests.Request("POST","https://store.invalid/order",json={"total":amount}).prepare()
    if req.method!="POST" or req.url!="https://store.invalid/order" or req.headers["Content-Type"]!="application/json":
        raise ValueError("transaction")
    results.append(json.loads(req.body)["total"])
print(json.dumps(dict(results=results,versions=installed,roots=sorted(roots),
    bundle_sha256=sha256(bundle).hexdigest(),requests_utils_sha256=sha256(Path(requests.utils.__file__).read_bytes()).hexdigest())))
"""


def versions(updated):
    return {**pythonlock.TRANSITIVE, **{k: pair[int(updated)] for k, pair in pythonlock.VERSIONS.items()}}


def filename(name, version):
    return f"{name.replace('-', '_')}-{version}-py3-none-any.whl"


def canonical_lock(updated):
    return "".join(f"{name}=={v} --hash=sha256:{pythonlock.PINS[filename(name, v)]}\n"
                   for name, v in sorted(versions(updated).items())).encode()


def copy_verified(root, catalog):
    require(root.is_dir() and not root.is_symlink())
    catalog.mkdir(mode=0o700)
    for name, pin in pythonlock.PINS.items():
        data = pep621.local_file(root / name, 16 << 20)
        require(sha(data) == pin)
        path = catalog / name
        path.write_bytes(data)
        path.chmod(0o400)


def projection(catalog):
    # Simulate only the review envelope for this developer test. The ordinary
    # approved job path remains separate and cannot choose this executable.
    changes = []
    inputs = {}
    for path, pkg in pythonlock.FILES.items():
        before, after = pythonlock.VERSIONS[pkg]
        old = pythonlock.source_bytes(pkg, False)
        new = pythonlock.source_bytes(pkg, True)
        inputs[path] = sha(old)
        row = dict(name=path, sha256=sha(old), candidate_sha256=sha(new))
        changes.append(dict(**row, edits=[dict(**row, byte_offset=len(pkg) + 2, before=before, after=after)]))
    review = dict(kind="pypi", research=sha(b"controlled trial only"), targets=pythonlock.VERSIONS,
                  expires=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                  inputs=inputs, files=changes)
    job = pep621.prepare(SOURCE, review, canonical_lock(False), pythonlock.PINS)
    result = pep621.resolve(job, sha(job), catalog)
    require(result["original_lock"].encode() == canonical_lock(False))
    require(result["candidate_lock"].encode() == canonical_lock(True))
    require(base64.b64decode(result["candidate_source"], validate=True) == SOURCE.replace(b"2.32.3", b"2.32.4"))
    return result, review


def inventory(root, catalog, updated, regression):
    # Compare package files to the exact approved archives before import.
    # pip writes new RECORDs, script wrappers and installation metadata.
    expected = {}
    for key, version in versions(updated).items():
        wheel = filename(key, version)
        require(sha((catalog / wheel).read_bytes()) == pythonlock.PINS[wheel])
        with ZipFile(catalog / wheel) as archive:
            for part in archive.infolist():
                if part.is_dir() or part.filename.endswith(".dist-info/RECORD"):
                    continue
                path = "packages/" + part.filename
                require(path not in expected)
                expected[path] = sha(archive.read(part))
    compared = len(expected)
    expected.update({"transaction.py": APP_PINS[int(regression)], "pyproject.toml": SOURCE_PINS[int(updated)],
                     "requirements.lock": sha(canonical_lock(updated))})
    actual = {}
    for item in root.rglob("*"):
        require(not item.is_symlink())
        if item.is_dir():
            continue
        require(item.is_file() and item.stat().st_size <= 1 << 20)
        name = item.relative_to(root).as_posix()
        if name not in expected:
            require(name == "packages/bin/normalizer" or
                    name.startswith("packages/") and name.endswith(
                        (".dist-info/INSTALLER", ".dist-info/REQUESTED", ".dist-info/RECORD")))
        actual[name] = sha(item.read_bytes())
    require(all(actual.get(k) == v for k, v in expected.items()))
    return sha(encode(actual)), compared


def install(root, catalog, updated, regression, result):
    root.mkdir()
    stage = root / "application"
    stage.mkdir()
    lock = result["candidate_lock" if updated else "original_lock"].encode()
    require(lock == canonical_lock(updated))
    (stage / "requirements.lock").write_bytes(lock)
    source = base64.b64decode(result["candidate_source"]) if updated else SOURCE
    (stage / "pyproject.toml").write_bytes(source)
    app = APP.replace(b"amount=value*count", b"amount=value*count+1") if regression else APP
    (stage / "transaction.py").write_bytes(app)
    env = {"PIP_CONFIG_FILE": os.devnull, "HOME": str(root), "TMPDIR": str(root)}
    options = dict(cwd=stage, env=env, check=True, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([sys.executable, "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check",
                    "install", "--no-index", "--no-cache-dir", "--only-binary=:all:", "--ignore-installed",
                    "--no-compile", "--require-hashes", "--find-links", str(catalog), "--target", "packages",
                    "-r", "requirements.lock"], timeout=45, stdout=subprocess.DEVNULL, **options)
    identity, compared = inventory(stage, catalog, updated, regression)
    tests = []
    for _ in range(2 if updated else 1):
        run = subprocess.run([sys.executable, "-ISB", "transaction.py"], timeout=15,
                             stdout=subprocess.PIPE, **options)
        observed = json.loads(run.stdout, object_pairs_hook=unique)
        roots = sorted(set(observed.pop("roots")) & set(WITHDRAWN))
        require(observed["versions"] == versions(updated) and roots == ([] if updated else WITHDRAWN))
        require(inventory(stage, catalog, updated, regression) == (identity, compared))
        values = observed["results"]
        require(len(values) == len(EXPECTED) and all(type(n) is int for n in values))
        tests.append(dict(observed, withdrawn_roots=roots, compared_files=compared, source_sha256=sha(source),
                          lock_sha256=sha(lock), artifact_sha256=identity, passed=values == EXPECTED,
                          transactions=len(values)))
    return tests


def trial(scenario, wheelhouse):
    require(scenario in ("candidate", "regression"))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        catalog = root / "wheels"
        copy_verified(wheelhouse, catalog)
        result, review = projection(catalog)
        original, = install(root / "baseline", catalog, False, False, result)
        require(original["passed"])
        work = root / "build"
        passed = False
        try:
            candidate, restart = install(work, catalog, True, scenario == "regression", result)
            passed = candidate["passed"] and restart["passed"]
        finally:
            disposition = "held" if passed else "quarantined"
            if work.exists():
                work.rename(root / disposition)
            recovery, = install(root / "restore", catalog, False, False, result)
            require(original == recovery)
        require(candidate == restart and passed == (scenario == "candidate"))
    return dict(schema="krino.pep621-trial/v1", scenario=scenario, pip=result["pip"],
                python=sys.version.split()[0], disposition=disposition, approval=False,
                independently_qualified=False, release_authorized=False, production_deployment=False,
                evidence="Controlled review and pinned wheels. Offline transactions only.",
                phases=dict(original=original, candidate=candidate, restart=restart, recovery=recovery),
                expected=EXPECTED, review=review, job_sha256=result["job_sha256"],
                locks={"original": result["original_lock"], "candidate": result["candidate_lock"]})


if __name__ == "__main__":
    try:
        private_worker(require)
        selected, folder = sys.argv[1:]
        sys.stdout.buffer.write(encode(trial(selected, Path(folder))))
    except Exception:
        sys.exit("Python trial held. Check worker limits, pinned packages and scope.")
