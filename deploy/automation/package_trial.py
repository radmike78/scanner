"""Offline, unprivileged package trial. No production inventory or host package writes."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile

import ansible_runner

ROOT = Path(__file__).resolve().parent
CATALOG = ROOT / 'packages'
LIMIT = 4 << 20


def command(*args):
    result = subprocess.run(args, check=True, timeout=6, capture_output=True,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/tmp"})
    if len(result.stdout) > LIMIT:
        raise ValueError("output limit")
    return result.stdout


def require(ok):
    if not ok:
        raise ValueError("package trial denied")


def digest(path, limit=LIMIT):
    require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def members(path, option):
    # Only preapproved, digest-pinned packages in the read-only image.
    # Stream the expanded data with a hard byte bound before parsing.
    with tempfile.TemporaryFile() as err:
        with subprocess.Popen(['/usr/bin/dpkg-deb', option, path], stdout=subprocess.PIPE,
                              stderr=err) as proc:
            try:
                buf = proc.stdout.read(LIMIT+1)
                require(len(buf) <= LIMIT and proc.wait(timeout=4) == 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
    result = {}
    with tarfile.open(fileobj=io.BytesIO(buf), mode="r:") as archive:
        for item in archive:
            name = item.name.removeprefix('./')
            if item.isdir():
                require(name in ('.', 'usr', 'usr/share') or re.fullmatch('usr/share/[a-z0-9+.-]+', name))
                continue
            require(item.isfile() and item.mode & 0o7111 == 0 and name not in result and
                    not item.pax_headers and len(result) < 128 and item.size <= LIMIT)
            result[name] = archive.extractfile(item).read()
    return result


def inspect_deb(path, name, version):
    control = members(path, '--ctrl-tarfile')
    require('control' in control and set(control) <= {'control', 'md5sums'})
    fields = command('/usr/bin/dpkg-deb', '-f', path, 'Package', 'Version', 'Architecture').decode().splitlines()
    require(fields == ['Package: '+name, 'Version: '+version, 'Architecture: all'])
    payload = members(path, '--fsys-tarfile')
    require(payload and all(re.fullmatch('usr/share/'+re.escape(name)+'/[a-zA-Z0-9][a-zA-Z0-9._-]*', f)
                            for f in payload))
    return payload


def transaction(folder, phase, name, version, payload):
    work = folder / phase
    work.mkdir(mode=0o700)
    events = []

    def record(event):
        if event["event"].startswith("runner_on_") and event["event"] != "runner_on_start":
            data = event["event_data"]
            events.append((event["event"], data.get("host"), data.get("task"), data.get("res", {}).get("changed")))
        return False

    result = ansible_runner.run(
        private_data_dir=str(work), project_dir=str(ROOT / "project"), playbook="package.yml",
        inventory={"all": {"hosts": {"lab": {"ansible_connection": "local",
                   "ansible_python_interpreter": sys.executable}}}},
        extravars={"scratch": str(folder), "phase": phase, "catalog_dir": str(CATALOG)},
        quiet=True, timeout=10, event_handler=record,
        envvars={"ANSIBLE_LOCAL_TEMP": str(work / "local"), "ANSIBLE_REMOTE_TEMP": str(work / "remote"),
                 "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORKS": "1", "LC_ALL": "C.UTF-8"})
    require(result.rc == 0 and result.status == "successful" and events == [
        ("runner_on_ok", "lab", "Restrict package trial to local scratch", False),
        ("runner_on_ok", "lab", "Install the approved data package into scratch", True)])
    root = folder/'root'
    db = root/'var/lib/dpkg'
    state = command('/usr/bin/dpkg-query', '--admindir='+str(db), '-W',
                    '-f=${Package}|${Version}|${Status}\n')
    require(state.decode() == name+'|'+version+'|install ok installed\n')
    require(command('/usr/bin/dpkg', '--root='+str(root), '--audit') == b'')
    verify_payload(root, payload)


def verify_payload(root, payload):
    # Check what dpkg actually left behind, including added files and mode
    # changes. Never follow links in the installed tree.
    require(not (root/'usr').is_symlink())
    found = set()
    for path in (root/'usr').rglob('*'):
        require(not path.is_symlink())
        if path.is_dir():
            continue
        name = str(path.relative_to(root))
        require(name in payload and path.is_file())
        st = path.stat()
        require(st.st_nlink == 1 and st.st_size == len(payload[name]) and
                st.st_mode & 0o7111 == 0 and path.read_bytes() == payload[name])
        found.add(name)
    require(found == set(payload))


def apt(folder, package, installed, candidate, stages):
    original = CATALOG/'baseline.deb'
    update = CATALOG/'candidate.deb'
    command('/usr/bin/dpkg', '--compare-versions', installed, 'lt', candidate)
    before = inspect_deb(original, package, installed)
    after = inspect_deb(update, package, candidate)
    require(before != after)
    db = folder/'root/var/lib/dpkg'
    for sub in ('updates','info','triggers'):
        (db/sub).mkdir(parents=True)
    for file in ('available','status'):
        (db/file).touch()
    transaction(folder, 'baseline', package, installed, before)
    stages.append('baseline')
    command('/usr/bin/apt-get', '--simulate', '--no-download', '--no-remove',
            '-o', 'Dir::State::status='+str(db/'status'), '-o', 'Dir::Etc::sourcelist=/dev/null',
            '-o', 'Dir::Etc::sourceparts=-', '-o', 'Dir::State::lists='+str(folder/'lists'),
            '-o', 'Dir::Cache='+str(folder/'cache'), 'install', '--', update)
    stages.append('resolution')
    try:
        transaction(folder, 'candidate', package, candidate, after)
        stages.append('candidate')
    finally:
        transaction(folder, 'recovery', package, installed, before)
        stages.append('recovery')


def dnf_resolution(folder, package, installed, candidate, stages):
    # DNF 4, metadata from the approved image and local signed RPM only.
    import dnf
    import rpm
    rpm_path = CATALOG/'candidate.rpm'
    signature = command('/usr/bin/rpmkeys', '--checksig', rpm_path)
    require(signature.rstrip().endswith(b'digests signatures OK'))
    with dnf.Base() as base:
        base.conf.plugins = False
        base.conf.cacheonly = True
        base.conf.cachedir = str(folder/'cache')
        base.conf.logdir = str(folder)
        base.fill_sack(load_system_repo=True, load_available_repos=False)
        current = list(base.sack.query().installed().filter(name=package))
        require(len(current)==1 and current[0].evr==installed and current[0].arch in ('noarch','x86_64'))
        stages.append('baseline')
        item, = base.add_remote_rpms([str(rpm_path)], strict=True)
        require(item.name==package and item.evr==candidate and item.arch==current[0].arch)
        def evr(p):
            return (str(p.epoch),p.version,p.release)
        require(rpm.labelCompare(evr(item),evr(current[0]))>0)
        base.package_install(item, strict=True)
        require(base.resolve(allow_erasing=False) and list(base.transaction.install_set)==[item] and
                list(base.transaction.remove_set)==current)
        stages.append('resolution')


def run(params, unique):
    require(os.geteuid()!=0 and platform.machine()=='x86_64')
    sel = params['selector']
    require(set(sel)=={'profile','distribution','repository','catalog_sha256'} and
            re.fullmatch('[a-z0-9][a-z0-9.-]{0,62}',sel['repository']))
    system = platform.freedesktop_os_release()
    deb = sel['profile']=='apt-private-root/v1'
    require(deb or sel['profile']=='dnf-resolution/v1')
    release = system['VERSION_ID'] if deb else system['VERSION_ID'].split('.')[0]
    require(sel['distribution']==system['ID']+'-'+release and
            sel['distribution'] in (('debian-12','debian-13','ubuntu-24.04') if deb else ('rhel-9','rocky-9','almalinux-9')))
    path = CATALOG/'catalog.json'
    require(digest(path,4096)==sel['catalog_sha256'])
    data = json.loads(path.read_bytes(),object_pairs_hook=unique)
    artifacts = ['baseline.deb','candidate.deb'] if deb else ['candidate.rpm']
    require(data=={'repository':sel['repository'],'distribution':sel['distribution'],
                   'artifacts':{n:digest(CATALOG/n) for n in artifacts}})
    stages = ['catalog']
    with tempfile.TemporaryDirectory(prefix='krino-pkg-',dir='/tmp') as temp:
        (apt if deb else dnf_resolution)(Path(temp),params['package_name'],params['installed_version'],
                                          params['candidate_version'],stages)
    return {'request':params['request'],'completed':stages,'state':'package_rehearsed' if deb else 'resolution_only'}
