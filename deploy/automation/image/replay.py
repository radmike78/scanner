"""Verify the closed public examples and reject corrupted copies. No customer packets."""
import json
import stat
import time
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import shutil

os.umask(0o077)
base=Path(sys.argv[1]).resolve()
pin=(base/"recorder.pin").read_text().strip()
authority=(base/"authority.pin").read_text().strip()


def verify(folder,valid,tenant="evaluation",recorder=pin,extra=()):
    result=subprocess.run([sys.argv[2],"image-review","--evidence",folder,"--tenant",tenant,
                           "--authority-sha256",authority,"--recorder-sha256",recorder,*extra],
                          capture_output=True,check=False,timeout=20)
    if not result.returncode or bool(result.stdout)!=valid:
        raise ValueError("expected held observation or hard rejection")
    if valid:
        row=json.loads(result.stdout)
        if folder.name=="debian":
            page=subprocess.run([*result.args,"--format","dashboard"],capture_output=True,timeout=20,check=False)
            if not page.returncode or b"On hold" not in page.stdout or b"Image remediation" not in page.stdout:
                raise ValueError("missing dashboard")
        if not row["holds"] or not row["recovery"] or row["record"]["production_authorized"]:
            raise ValueError("unsafe observation")
        return row


def verify_layouts(label,record):
    source=Path(sys.argv[3])/(record["trial"]+"-"+record["job"])
    with tempfile.TemporaryDirectory() as tmp:
        # Independent copies break the worker's permitted within-batch hard
        # links. Do not publish layers or accept untrusted layouts here.
        root=Path(tmp)
        for stage in ("original","candidate"):
            shutil.copytree(source/stage/"image",root/stage,symlinks=True)
        for path in root.rglob("*"):
            mode=path.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError("unexpected object")
            path.chmod(0o700 if stat.S_ISDIR(mode) else 0o600)
        args=("--images",str(root))
        start=time.monotonic()
        result=verify(base/label,True,extra=args)
        if not result["image_layers_verified"] or not result["inventory_replayed"] or result["independently_qualified"]:
            raise ValueError("incorrect image verification scope")
        print(label,"verified both OCI layouts and inventories in",round(time.monotonic()-start,3),"seconds")
        if label!="debian":
            return
        for stage in ("original","candidate"):
            manifest=json.loads((base/label/(stage+".manifest.json")).read_bytes())
            layer=root/stage/"blobs/sha256"/manifest["layers"][-1]["digest"].removeprefix("sha256:")
            with layer.open("r+b") as stream:
                first=stream.read(1)
                stream.seek(0)
                stream.write(bytes([first[0]^1]))
            verify(base/label,False,extra=args)
            with layer.open("r+b") as stream:
                stream.write(first)
            saved=root/"saved"
            layer.rename(saved)
            verify(base/label,False,extra=args)
            layer.symlink_to(saved)
            verify(base/label,False,extra=args)
            layer.unlink()
            saved.rename(layer)
        (root/"candidate").rename(root/"other")
        (root/"original").rename(root/"candidate")
        (root/"other").rename(root/"original")
        verify(base/label,False,extra=args)
        print("Rejected modified, missing and symlinked layers on each side and swapped OCI layouts")


originals=[]
for label in ("debian","ubuntu","alpine","negative"):
    row=verify(base/label,True)
    if not row["inventory_replayed"] or row["image_layers_verified"] or row["independently_qualified"]:
        raise ValueError("packet alone cannot verify actual layers")
    if len(sys.argv)==4:
        verify_layouts(label,row["record"])
    if row["application"]!=(label!="negative"):
        raise ValueError("incorrect application verdict")
    if label in ("alpine","negative"):
        originals.append(row["record"]["original"]["manifest"])
if len(set(originals))!=1:
    raise ValueError("not the same original")
verify(base/"debian",False,tenant="other")
verify(base/"debian",False,recorder="0"*64)
verify(base/"debian",False,extra=("--assessor-sha256","1"*64))
with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)/"copy"
    shutil.copytree(base/"debian",path)
    for filename in ("plan.json","plan.sig","record.json","record.bundle","original.bundle",
                     "history.jsonl","candidate.manifest.json","candidate.att","candidate.syft-json",
                     "original.spdx-json","candidate.cyclonedx-json","original.build.log","candidate.Containerfile"):
        target=path/filename
        raw=target.read_bytes()
        target.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        verify(path,False)
        target.write_bytes(raw)
    shutil.copyfile(base/"ubuntu"/"candidate.att",path/"candidate.att")
    verify(path,False)
print("4 held lab receipts verified, shared original verified, 17 invalid packets rejected")

if len(sys.argv)==4 or (base/"coordinated").exists():
    row=verify(base/"coordinated",True)
    if row["advisory_targets"]!={"python:requests":"CVE-2024-47081","python:certifi":"CVE-2024-39689"}:
        raise ValueError("missing advisory scope")
    flag="--expected-repair-sha256"
    if not verify(base/"coordinated",True,extra=(flag,row["repair_sha256"]))["expected_repair_matched"]:
        raise ValueError("unmatched repair")
    for wrong in ("0"*64,"",row["record"]["plan"]):
        verify(base/"coordinated",False,extra=(flag,wrong))
    verify(base/"coordinated",False,extra=(flag,"0"*64,flag,row["repair_sha256"]))
    verify(base/"alpine",False,extra=(flag,row["repair_sha256"]))
    print("Repair identity and five rejection controls verified")
    if not row["application"] or any(not probe["python_client"] for probe in row["record"]["tests"].values()):
        raise ValueError("Python client contract failed")
    if len(sys.argv)==4:
        verify_layouts("coordinated",row["record"])
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"copy"
        shutil.copytree(base/"coordinated",path)
        for filename in ("original.requirements.in","candidate.requirements.txt","python-plan.json",
                         "original.requirements.lock","candidate.requirements.lock"):
            target=path/filename
            raw=target.read_bytes()
            target.write_bytes(raw+b" ")
            verify(path,False)
            target.write_bytes(raw)
        if (path/"console.pem").exists():
            for name in ("console.pem","approve","request"):
                item=path/name
                raw=item.read_bytes()
                item.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                verify(path,False)
                item.write_bytes(raw)
            print("Three substituted console authorization records rejected")
    print("Coordinated repair, offline locks and Python client verified. Five substitutions rejected.")
