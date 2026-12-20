"""Regenerate per-module Maven inventories from a separately approved offline job."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from java_trial import JAVA, classpath, read, require, run, sha, write
sys.path.pop(0)

GAV = re.compile(r'([a-zA-Z0-9][a-zA-Z0-9._-]*):([a-zA-Z0-9][a-zA-Z0-9._-]*):([0-9]{1,8}(?:\.[0-9]{1,8}){2})')
POM = '{http://maven.apache.org/POM/4.0.0}'


def descriptor(data, gav):
    """Require closed, literal package metadata before Maven touches the cache."""
    text = data.decode('utf8')
    require(not any(s in text for s in ('<!', '$', '&', '\x00')))
    root = ET.fromstring(text)
    prefix = POM if root.tag == POM + 'project' else ''
    require(root.tag == prefix + 'project')

    def fields(element, keys):
        names = [node.tag.removeprefix(prefix) for node in element]
        require(len(names) == len(set(names)) and set(names) <= keys)
        for child in element:
            require(child.tag.startswith(prefix) and not child.attrib)
            if child.tag != prefix + 'dependencies':
                require(not len(child) and child.text)
        return {name: node.text.strip() for name, node in zip(names, element) if name != 'dependencies'}

    def coordinates(row):
        pin = ':'.join(row[key] for key in ('groupId', 'artifactId', 'version'))
        require(len(pin) <= 256 and GAV.fullmatch(pin) and '..' not in pin)
        return pin

    common = {'groupId', 'artifactId', 'version'}
    row = fields(root, common | {'modelVersion', 'packaging', 'dependencies', 'name', 'description'})
    require(row['modelVersion'] == '4.0.0' and coordinates(row) == gav and row.get('packaging', 'jar') == 'jar')
    seen = set()
    for child in root.findall(prefix + 'dependencies/*'):
        require(child.tag == prefix + 'dependency' and not child.attrib and len(seen) < 256)
        row = fields(child, common | {'type', 'scope', 'optional'})
        require(row.get('type', 'jar') == 'jar' and row.get('scope', 'compile') in ('compile', 'runtime'))
        require(row.get('optional', 'false') in ('true', 'false'))
        name = coordinates(row).rsplit(':', 1)[0]
        require(name not in seen)
        seen.add(name)


def stage(source, repo, approved):
    total = 0
    for gav, hashes in approved.items():
        match = GAV.fullmatch(gav)
        require(match and '..' not in gav and len(gav) <= 256 and len(hashes) == 2)
        group, artifact, version = match.groups()
        directory = Path(*group.split('.'), artifact, version)
        original = source / directory
        require(original.resolve(strict=True) == original)
        (repo / directory).mkdir(parents=True, exist_ok=True)
        for ext, pin, limit in zip(('pom', 'jar'), hashes, (128 << 10, 64 << 20)):
            filename = f'{artifact}-{version}.{ext}'
            raw = read(original / filename, limit)
            total += len(raw)
            require(total <= 512 << 20 and sha(raw) == pin)
            if ext == 'pom':
                descriptor(raw, gav)
            write(repo / directory / filename, raw)


def compare(request, raw, approved):
    require(0 < len(raw) <= 128 << 10 and raw.endswith(b'\n'))
    versions = {}
    for row in raw.decode('ascii').splitlines():
        gav, pom, jar = row.split(' ')
        require(approved[gav] == [pom, jar])
        key, version = gav.rsplit(':', 1)
        require(key not in versions and len(versions) < 256)
        versions[key] = version
    for pin in request.splitlines():
        role, gav = pin.split(' ')
        key, version = gav.rsplit(':', 1)
        require(versions.get(key) == version or role == 'M' and key not in versions)
    return versions


def offline_classpath(home):
    # Authenticate the complete Maven distribution first. JDK source launch
    # can open each JAR repeatedly. Keep only the offline resolver subset to
    # stay inside the worker's existing 128-descriptor ceiling.
    paths = classpath(home).split(os.pathsep)
    needed = ("maven-artifact-", "maven-builder-support-", "maven-model-", "maven-repository-metadata-",
              "maven-resolver-api-", "maven-resolver-impl-", "maven-resolver-named-locks-",
              "maven-resolver-provider-", "maven-resolver-spi-", "maven-resolver-util-", "maven-slf4j-provider-",
              "javax.inject-", "plexus-utils-", "plexus-interpolation-", "slf4j-api-")
    return os.pathsep.join(path for path in paths if Path(path).name.startswith(needed))


def resolve(payload, pin, checker, home, source):
    require(len(payload) <= 4 << 20 and sha(payload) == pin)
    with tempfile.TemporaryDirectory() as folder:
        scratch = Path(folder)
        job = json.loads(run(scratch, [checker, pin], payload).stdout)
        expires = dt.datetime.fromisoformat(job['expires'].replace('Z', '+00:00'))
        repo = scratch / 'repo'
        stage(source, repo, job['approved'])
        cmd = [*JAVA, '-cp', offline_classpath(home), HERE / 'java_resolve.java', repo]
        changes, inventories, cache = {}, {}, {}
        for name, requests in sorted(job['requests'].items()):
            graphs, locks = [], []
            for request in requests:
                require(expires > dt.datetime.now(dt.timezone.utc))
                if request not in cache:
                    cache[request] = run(scratch, cmd, request.encode('ascii')).stdout
                raw = cache[request]
                graphs.append(compare(request, raw, job['approved']))
                locks.append(raw.decode('ascii'))
            old, new = graphs
            require(old.keys() == new.keys())
            for key in old:
                pair = [old[key], new[key]]
                if key in job['targets']:
                    require(pair == job['targets'][key])
                    changes[key] = pair
                else:
                    require(old[key] == new[key])
            inventories[name] = {'original': locks[0], 'candidate': locks[1]}
        require(changes == job['targets'] and expires > dt.datetime.now(dt.timezone.utc))
        return {'job_sha256': pin, 'maven': '3.9.11', 'changes': changes,
                'candidate': job['candidate'], 'inventories': inventories,
                'status': 'resolved_only_pending_application_and_security_tests'}


if __name__ == '__main__':
    try:
        os.umask(0o077)
        require(len(sys.argv) == 5)
        maven, source, checker, pin = sys.argv[1:]
        report = resolve(sys.stdin.buffer.read((4 << 20) + 1), pin, Path(checker).resolve(strict=True),
                         Path(maven).resolve(strict=True), Path(source).resolve(strict=True))
        print(json.dumps(report, sort_keys=True))
    except Exception:
        sys.exit('Maven resolution held. Verify the approved review, expiry, local descriptors, hashes and transitive changes.')
