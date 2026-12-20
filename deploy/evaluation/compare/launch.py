"""A closed comparison on two inert fixtures. No target or endpoint arguments."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

from . import fixtures
import clair_service

TOOLS = (
    ("trivy","aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz",
     "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
     "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"),
    ("grype","anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz",
     "f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538",
     "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b"),
)


def download(root, run, name, path, archive_hash, binary_hash):
    archive = root/(name+".tgz")
    run("curl","-q","--fail","--silent","--show-error","--location","--proto","=https",
        "--proto-redir","=https","--max-redirs","4","--max-filesize","60000000",
        "--max-time","180","--retry","1","--output",archive,"https://github.com/"+path,timeout=380)
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=archive_hash:
        raise RuntimeError(name+" release archive failed integrity verification")
    with tarfile.open(archive, "r:gz") as package:
        for source, target, limit in [(name,name,200000000),("LICENSE",name+".LICENSE",65536)]:
            member=package.getmember(source)
            if not member.isfile() or not 0<member.size<=limit:
                raise RuntimeError("Unexpected release member")
            with package.extractfile(member) as data, (root/target).open("xb") as output:
                shutil.copyfileobj(data,output)
    archive.unlink()
    with (root/name).open("rb") as data:
        h=hashlib.sha256()
        for block in iter(lambda: data.read(1<<20),b""):
            h.update(block)
    if h.hexdigest()!=binary_hash:
        raise RuntimeError(name+" binary integrity failure")
    (root/name).chmod(0o555)


def build(root, image, run, resource):
    archive=root/"src.tar"
    run("git","archive","-o",archive,"HEAD","cmd/krino-compare","cmd/krino-audit","pkg","internal","go.mod","go.sum",
        "deploy/evaluation/compare","scripts/platform_image.py","scripts/build_evidence.py","scripts/cli_provenance.py")
    run("tar","-xf",archive,"-C",root)
    archive.unlink()
    sys.path.insert(0,str(root/"scripts"))
    import platform_image
    for tool in TOOLS:
        download(root,run,*tool)
    fixtures.images(root,platform_image)
    fixtures.native(root)
    fixtures.databases(root)
    for path in root.iterdir():
        if path.is_file() and path.suffix in (".gz",".zip",".json",".tar",".LICENSE"):
            path.chmod(0o444)
    target = "dispatch" if os.getenv("GITHUB_ACTIONS") == "true" else "comparison"
    run("podman","build","--layers","--target",target,"--label",resource,"-t",image,"-f",
        root/"deploy/evaluation/compare/Containerfile",root,timeout=900)


def main(args, prerequisites, owned, run, pod, stop, wait, resource):
    parser=argparse.ArgumentParser(description="Run Trivy, Grype, Clair and Krino against two fixed synthetic images.")
    parser.add_argument("--output",type=Path,help="New private Krino snapshot in a trusted directory")
    opts=parser.parse_args(args)
    if opts.output and os.path.lexists(opts.output):
        parser.error("Choose a new output filename.")
    info=prerequisites()
    if (info["host"]["arch"]!="amd64" or info["host"]["cpus"]<2 or info["host"]["memTotal"]<5500*1024**2
            or shutil.disk_usage(info["store"]["graphRoot"]).free<5*1024**3):
        raise RuntimeError("The comparison needs Linux amd64, two CPUs, 6 GiB RAM and 5 GiB free storage.")
    lock=os.open(info["store"]["graphRoot"],os.O_RDONLY)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    prefix="krino-lab-"+secrets.token_hex(8)
    image="localhost/"+prefix+":test"
    server=prefix+"-clair"
    print("Building the isolated comparison. Synthetic images and advisory only.",flush=True)
    def service(action):
        return clair_service.service(action,info,owned,run,pod,stop,wait,resource,server)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            build(Path(tmp),image,run,resource)
        service("start")
        update=subprocess.run(["podman","exec","-i",server,"/usr/bin/clairctl","--config",
                               "/config/config.yaml","import-updaters","-"],input=fixtures.update(),
                              capture_output=True,timeout=40)
        if update.returncode:
            raise RuntimeError("Synthetic Clair advisory import failed")
        print("Running Trivy, Grype, Clair and Krino. No production feeds or target workloads.",flush=True)
        sandbox=["podman","run","--rm","-i","--name",prefix,"--pull=never","--http-proxy=false",
                               "--label",resource,"--network=container:"+server+"-db","--user=65532:65532",
                               "--cap-drop=all","--security-opt=no-new-privileges","--read-only",
                               "--pids-limit=128","--memory=2560m","--cpus=2","--tmpfs",
                               "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777"]
        result=subprocess.run([*sandbox,image],
                              input=clair_service.ticket(run,server+"-db"), stdout=subprocess.PIPE,timeout=110)
        if result.returncode or not result.stdout:
            raise RuntimeError("Comparison incomplete. Do not interpret missing observations as a pass.")
        if len(result.stdout)>65536 or json.loads(result.stdout).get("schema")!="krino.snapshot/v1":
            raise RuntimeError("Unexpected comparison output")
        if os.getenv("GITHUB_ACTIONS") == "true":
            print("Checking the console worker separately on the two synthetic fixtures.",flush=True)
            # Each 15-selection group gets its own 20-second Clair ticket.
            # Keep the original whole-matrix time budget and fail on any gap.
            deadline = time.monotonic() + 80
            for fixture in ("affected", "patched"):
                for mode in ("sequential", "concurrent"):
                    group = fixture + "-" + mode
                    token = clair_service.ticket(run, server+"-db")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError("Comparison deadline exceeded")
                    subprocess.run([*sandbox, "--entrypoint", "/dispatch", "-e", "KRINO_FIXED_DISPATCH=1",
                                    "-e", "KRINO_FIXED_GROUP="+group, image,
                                    "-test.run=^TestComparisonDispatch$", "-test.v", "-test.timeout=20s"],
                                   input=token, check=True, timeout=min(20, remaining))
        if opts.output:
            with os.fdopen(os.open(opts.output,os.O_EXCL|os.O_CREAT|os.O_WRONLY,0o600),"wb") as out:
                out.write(result.stdout)
        print("Comparison passed for the synthetic advisory only.")
    finally:
        if owned("container",prefix):
            pod("rm","-f",prefix)
        service("uninstall")
        if owned("image",image):
            pod("rmi",image)
