"""Disposable, isolated example registry. Two fixed inert images and one historical advisory."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
import tempfile

from scanner_media import check, stage

DOMAIN = "krino-sample.test"
HOST = DOMAIN+":5443"
REPO = "example/minimist"
LABEL = "io.krino.disposable-registry"
TAG = "localhost/krino-eval-sample-registry:local"
READER = "krino-eval-sample-reader"
SERVER = "krino-eval-sample-content"


def dump(path, value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    path.write_bytes(data)
    path.chmod(0o600)
    return hashlib.sha256(data).hexdigest()


def prepare(root, *, preview=False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"scripts"))
    import audit_smoke
    audit, reader, grant, server = (root/n for n in ["audit", "reader", "grant", "server"])
    for folder in (audit, reader, grant, server):
        folder.mkdir(mode=0o700)
    audit_smoke.stage(audit)
    (audit/"npm.zip").chmod(0o600)
    policy = json.loads((audit/"policy.json").read_bytes())
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN="+DOMAIN, "-addext", "subjectAltName=DNS:"+DOMAIN,
                    "-out", server/"ca.pem", "-keyout", server/"key.pem"], check=True, timeout=15,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    metadata, pull = secrets.token_hex(32), secrets.token_hex(32)
    origin = dict(registry="sample", authority=HOST, repository=REPO)
    objects = {}
    for img in policy["images"]:
        tag = img["application"].split()[-1]
        check(tag in ("1.2.5", "1.2.6"))
        img.update(origin=origin, application="Demo minimist "+tag)
        with tarfile.open(audit/(img["digest"][7:]+".tar"), "r:") as archive:
            def blob(digest):
                data = archive.extractfile("blobs/sha256/"+digest[7:]).read()
                check("sha256:"+hashlib.sha256(data).hexdigest() == digest)
                return data

            def route(permission, path, data):
                objects[permission+":/v2/"+REPO+"/"+path] = base64.b64encode(data).decode()

            manifest = blob(img["digest"])
            doc = json.loads(manifest)
            route("read", "manifests/"+tag, manifest)
            route("pull", "manifests/"+img["digest"], manifest)
            config = doc["config"]["digest"]
            route("read", "blobs/"+config, blob(config))
            route("pull", "blobs/"+config, blob(config))
            for layer in doc["layers"]:
                route("pull", "blobs/"+layer["digest"], blob(layer["digest"]))
    dump(server/"catalog.json", dict(Reader=metadata, Pull=pull, Expires=policy["expires"], Objects=objects))
    audit_pin = dump(audit/"policy.json", policy)
    # Only policy and reviewed historical feed enter the worker. The two
    # archives used above to generate registry data never enter this volume.
    if preview:
        return policy, audit_pin, None
    stage(audit, audit_pin, root/"audit.tar")
    for folder, token in [(reader, metadata), (grant, pull)]:
        dump(folder/"auth.json", dict(host=HOST, token=token))
        (folder/"ca.pem").write_bytes((server/"ca.pem").read_bytes())
        connections = [dict(id="sample", tenant="local", host=HOST, catalog=False, repositories=[REPO],
                            credential_file="/"+folder.name+"/auth.json", ca_file="/"+folder.name+"/ca.pem",
                            requests_per_second=10, page_size=10, interval_seconds=60)]
        if folder == reader:
            dump(folder/"connections.json", connections)
        else:
            grants = [{k:v for k,v in img.items() if k != "application"} for img in policy["images"]]
            transfer_pin = dump(folder/"policy.json", dict(connections=connections, grants=grants,
                                audit_pin=audit_pin, expires=policy["expires"]))
    for folder in (reader, grant, server):
        with tarfile.open(root/(folder.name+".tar"), "x:") as archive:
            directory = tarfile.TarInfo(".")
            directory.type = tarfile.DIRTYPE
            directory.uid = directory.gid = 70
            directory.mode = 0o700
            archive.addfile(directory)
            for path in sorted(folder.iterdir()):
                item = tarfile.TarInfo(path.name)
                item.uid = item.gid = 70
                item.mode = 0o400
                item.size = path.stat().st_size
                with path.open("rb") as stream:
                    archive.addfile(item, stream)
    return policy, audit_pin, transfer_pin


def network_info(app):
    status = app.run("podman", "network", "exists", app.INTERNAL, check=False)
    if status.returncode == 1:
        return None
    status.check_returncode()
    return json.loads(app.pod("network", "inspect", app.INTERNAL))[0]


def cleanup(app, volumes):
    # Never retire database, assessment records or separately managed inputs.
    resources = [(kind, name, app.owned(kind, name))
                 for kind, name in [("container", app.SAMPLE), *[("volume", n) for n in volumes]]]
    net = network_info(app)
    for kind, name, obj in resources:
        if obj is not None:
            labels = obj.get("Labels") or obj.get("Config", {}).get("Labels") or {}
            check(labels.get(LABEL) == "v1", "Refusing to remove non-sample resource "+name)
    if net is not None:
        check((net.get("labels") or {}).get(LABEL) == "v1", "Refusing to remove non-sample bridge.")
    for kind, name, obj in resources:
        if obj is not None:
            if kind == "container":
                app.stop({name: obj})
            else:
                app.pod("volume", "rm", name)
    if net is not None:
        app.pod("network", "rm", app.INTERNAL)
    print("Disposable registry and sample inputs removed. Assessment records and service images retained.")


def main(argv, app):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("review", "start", "cleanup"))
    parser.add_argument("--authorize-example", action="store_true", help="Authorize only the reviewed inert example")
    parser.add_argument("--yes", action="store_true", help="Remove only stopped example resources")
    args = parser.parse_args(argv)
    if args.authorize_example != (args.action == "start") or args.yes != (args.action == "cleanup"):
        parser.error("Use review, start --authorize-example or cleanup --yes.")
    os.umask(0o077)
    if args.action == "review":
        with tempfile.TemporaryDirectory() as temp:
            policy, _, _ = prepare(Path(temp), preview=True)
            print("Synthetic metadata only ·", HOST, REPO, "· historical minimist CVE-2021-44906")
            for image in policy["images"]:
                print(image["application"], image["platform"], image["digest"])
            print("Read-only discovery and digest-specific transfer on a private internal bridge for 20 minutes.")
            print("No application execution, publication or production access.")
        return
    info = app.prerequisites()
    lock = os.open(info["store"]["graphRoot"], os.O_RDONLY | os.O_DIRECTORY)
    volumes = {app.INPUT:"audit", app.GRANT:"grant", READER:"reader", SERVER:"server"}
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for service in (app.WEB, app.PROCESSOR, app.DB, app.TRIAL, app.AUDIT, app.TRANSFER):
            check(app.owned("container", service) is None, "Stop the local evaluation before using the sample.")
        if args.action == "cleanup":
            return cleanup(app, volumes)
        check(not app.run("git", "status", "--porcelain").stdout, "Use a clean reviewed checkout.")
        check(info["host"].get("networkBackend") == "netavark", "Use local Netavark with internal DNS enabled.")
        for volume in (*volumes, app.DATA, app.EXCHANGE, app.PEER, app.SOCKET, app.CHANNEL, app.RELAY):
            check(app.owned("volume", volume) is None, "Use a clean disposable account without prior evaluation volumes.")
        check(network_info(app) is None and app.owned("container", app.SAMPLE) is None,
              "Sample bridge or registry already exists.")
        app.IMAGES.update({app.SAMPLE:TAG, app.AUDIT:"localhost/krino-eval-audit:local",
                           app.TRANSFER:"localhost/krino-eval-transfer:local"})
        rev = app.run("git", "rev-parse", "HEAD").stdout.strip()
        app.build(info, rev)
        ids = {n:app.image_kit().check_id(app.owned("image", tag), rev) for n, tag in app.IMAGES.items()}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            policy, audit, grant = prepare(root)
            labels = ["--label", app.RESOURCE, "--label", LABEL+"=v1"]
            app.pod("network", "create", "--internal", *labels, app.INTERNAL)
            network = app.transfer_network()
            check(network_info(app).get("dns_enabled"), "The disposable bridge needs internal DNS.")
            for name, source in volumes.items():
                extra = ["--label", "io.krino.policy="+audit] if name == app.INPUT else []
                app.pod("volume", "create", *labels, *extra, name)
                app.pod("volume", "import", name, str(root/(source+".tar")))
            flags = ["--pull=never", "--read-only", "--user", "70:70", "--cap-drop=all",
                     "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=256m", "--cpus=1",
                     "--network="+network]
            app.pod("run", "-d", "--name", app.SAMPLE, *labels, *flags, "--network-alias", DOMAIN,
                    "-v", SERVER+":/example:ro,Z,nocopy,nodev,nosuid,noexec", ids[app.SAMPLE])
    finally:
        os.close(lock)
    print("Synthetic registry example · historical data · expires", policy["expires"], flush=True)
    app.run("./quickstart.sh", "live", "--audit-pin", audit, "--transfer-pin", grant, show=True, timeout=360)
    result = app.pod("run", "--rm", *flags, "-v", app.PEER+":/peer:ro,z", "-v",
                     READER+":/reader:ro,Z,nocopy,nodev,nosuid,noexec", "--entrypoint", "/krino-platform",
                     ids[app.TRANSFER], "registry-sync", "--config", "/peer/manager",
                     "--input", "/reader/connections.json", timeout=120)
    check(json.loads(result) == {"sample":"connected"}, "Sample registry synchronization incomplete.")
    print("Open Integrations, choose sample and select example/minimist. No scan submitted yet.")
