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


def build(folder, distribution='debian-13', versions=('1.0', '1.1')):
    directory=folder/'packages'
    directory.mkdir()
    pkg=folder/'data'
    control=pkg/'DEBIAN'
    control.mkdir(parents=True)
    control.chmod(0o755)
    share=pkg/'usr/share/krino-example'
    share.mkdir(parents=True)
    pins={}
    for phase,version in zip(('baseline', 'candidate'), versions, strict=True):
        (control/'control').write_text('Package: krino-example\nVersion: '+version+'\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: Inert data package\n')
        (share/'version').write_text(version)
        path=directory/(phase+'.deb')
        subprocess.run(['/usr/bin/dpkg-deb','--build',pkg,path],check=True,capture_output=True)
        pins[path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
    catalog=json.dumps(dict(repository='lab-only',distribution=distribution,artifacts=pins)).encode()
    (directory/'catalog.json').write_bytes(catalog)
    return hashlib.sha256(catalog).hexdigest()


def recovery_after_failure():
    # Real local Ansible transactions. Fail the candidate postflight by
    # changing the mode of an inert file inside the disposable root.
    import runpy
    versions = ('1:1.0-1+deb13u1', '1:1.0-1+deb13u2')
    with tempfile.TemporaryDirectory(dir='/tmp') as temp, tempfile.TemporaryDirectory(
            prefix='krino-pkg-', dir='/tmp') as scratch:
        folder, work = Path(temp), Path(scratch)
        build(folder, versions=versions)
        trial = runpy.run_path(str(HERE/'package_trial.py'))
        verify = trial['verify_payload']
        changed = []
        def postflight(root, payload):
            file = root/'usr/share/krino-example/version'
            if file.read_text() == versions[1]:
                file.chmod(0o755)
                changed.append('candidate')
            verify(root, payload)
        # Only the disposable test module has this fault injection hook.
        trial['apt'].__globals__.update(CATALOG=folder/'packages', verify_payload=postflight)
        stages = []
        try:
            trial['apt'](work, 'krino-example', *versions, stages)
        except ValueError:
            assert changed == ['candidate'] and stages == ['baseline', 'resolution', 'recovery']
        else:
            raise AssertionError('changed candidate mode escaped validation')
        assert (work/'root/usr/share/krino-example/version').read_text() == versions[0]
    print('Rejected changed candidate permissions and verified restoration of the original Debian revision')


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
    recovery_after_failure()
    assert before==Path('/var/lib/dpkg/status').read_bytes()
    print('Six negative cases rejected and host package status unchanged')


if __name__=='__main__':
    smoke()
