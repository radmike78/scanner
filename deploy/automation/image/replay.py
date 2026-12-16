"""Verify the closed public examples and reject corrupted copies. No customer packets."""
import json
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


originals=[]
for label in ("debian","ubuntu","alpine","negative"):
    row=verify(base/label,True)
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
