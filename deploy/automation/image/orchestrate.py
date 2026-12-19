"""Ansible Runner dispatch for the public disposable image lab only."""
import os
from pathlib import Path
import re
import sys
import tempfile

import ansible_runner


def dispatch(root, authority, tenant="evaluation"):
    if tenant not in ("evaluation","local"):
        raise ValueError("invalid lab")
    here=Path(__file__).resolve().parent
    if os.geteuid()==0 or not re.fullmatch(r"[0-9a-f]{64}",authority) or not re.fullmatch(r"/[a-zA-Z0-9_./-]+",str(root)):
        raise ValueError("invalid worker context")
    events=[]

    def observe(event):
        if event["event"].startswith("runner_on_") and event["event"] != "runner_on_start":
            data=event.get("event_data",{})
            events.append((event["event"],data.get("host"),data.get("task")))
        return False

    with tempfile.TemporaryDirectory(dir=root) as state:
        result=ansible_runner.run(
            private_data_dir=state,project_dir=str(here/"project"),playbook="qualify.yml",
            inventory={"all":{"hosts":{"image_lab":{"ansible_connection":"local",
                       "ansible_python_interpreter":sys.executable}}}},
            extravars={"tenant":tenant,"lab":str(root),"provider":str(here/"worker.py"),"authority":authority},
            envvars={"ANSIBLE_FORKS":"1","ANSIBLE_NOCOLOR":"1","LC_ALL":"C.UTF-8",
                     "ANSIBLE_LOCAL_TEMP":state+"/local","ANSIBLE_REMOTE_TEMP":state+"/remote"},
            quiet=True,timeout=1150,event_handler=observe)
        if result.rc!=0 or result.status!="successful" or events!=[
                ("runner_on_ok","image_lab","Run the approved offline image provider")]:
            print("Dispatch status",result.status,result.rc,[e[0] for e in events])
            raise RuntimeError("image lab dispatch failed, inspect the private worker state")
    print("Ansible Runner completed the signed local image plan")


if __name__=="__main__":
    os.umask(0o077)
    dispatch(Path(sys.argv[1]).resolve(strict=True),sys.argv[2],*sys.argv[3:])
