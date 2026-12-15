"""Smoke test for a disposable Debian 13 account. No host database writes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent


def build(folder, distribution='debian-13'):
    directory=folder/'packages'
    directory.mkdir()
    pkg=folder/'data'
    control=pkg/'DEBIAN'
    control.mkdir(parents=True)
    control.chmod(0o755)
    share=pkg/'usr/share/krino-example'
    share.mkdir(parents=True)
    pins={}
    for phase,version in [('baseline','1.0'),('candidate','1.1')]:
        (control/'control').write_text('Package: krino-example\nVersion: '+version+'\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: Inert data package\n')
        (share/'version').write_text(version)
        path=directory/(phase+'.deb')
        subprocess.run(['/usr/bin/dpkg-deb','--build',pkg,path],check=True,capture_output=True)
        pins[path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
    catalog=json.dumps(dict(repository='lab-only',distribution=distribution,artifacts=pins)).encode()
    (directory/'catalog.json').write_bytes(catalog)
    return hashlib.sha256(catalog).hexdigest()


def smoke():
    if os.geteuid()==0:
        raise RuntimeError('requires an unprivileged test account')
    os.umask(0o077)
    before=Path('/var/lib/dpkg/status').read_bytes()
    with tempfile.TemporaryDirectory(dir='/tmp') as temp:
        folder=Path(temp)
        for file in ('runner.py','package_trial.py'):
            shutil.copy(HERE/file,folder/file)
        shutil.copytree(HERE/'project',folder/'project')
        pin=build(folder)
        selector=dict(profile='apt-private-root/v1',distribution='debian-13',repository='lab-only',catalog_sha256=pin)
        request=dict(selector=selector,package_name='krino-example',installed_version='1.0',candidate_version='1.1',request='a'*64)
        def check(data,valid=False):
            run=subprocess.run([sys.executable,'-IB',folder/'runner.py'],input=json.dumps(data).encode(),capture_output=True,timeout=42)
            if valid:
                assert run.returncode==0 and json.loads(run.stdout)==dict(request='a'*64,state='package_rehearsed',
                    completed=['catalog','baseline','resolution','candidate','recovery'])
            else:
                assert run.returncode and not run.stdout
        check(request,True)
        print('Ansible and APT with private dpkg state passed 1.0 -> 1.1 -> 1.0, including installed payload checks')
        check(dict(request,package_name='other'))
        check(dict(request,candidate_version='1.0'))
        check(dict(request,selector=dict(selector,distribution='ubuntu-24.04')))
        check(dict(request,selector=dict(selector,repository='wrong')))
        check(dict(request,selector=dict(selector,profile='dnf-resolution/v1')))
        (folder/'packages/candidate.deb').write_bytes(b'substituted')
        check(request)
    assert before==Path('/var/lib/dpkg/status').read_bytes()
    print('Six negative cases rejected and host package status unchanged')


if __name__=='__main__':
    smoke()
