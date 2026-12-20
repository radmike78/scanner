"""Exercise offline resolver against inert two-module fixtures and fail-closed controls."""
from base64 import b64encode
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from subprocess import CalledProcessError
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from java_project import compare, descriptor, resolve
from java_trial import dependency, project, jar, require, sha, write


def fixture(repo):
    inventory = {}
    for key, ver in [('lib', '1.1.0'), ('lib', '1.3.0'), ('client', '1.0.0'), ('client', '1.2.0')]:
        dest = repo / 'lab' / key / ver
        dest.mkdir(parents=True)
        deps = '<dependencies>' + dependency('lib', '1.1.0') + '</dependencies>' if key == 'client' else ''
        doc = project(key, ver, deps).encode()
        payload = jar({})
        write(dest / f'{key}-{ver}.pom', doc)
        write(dest / f'{key}-{ver}.jar', payload)
        inventory[f'lab:{key}:{ver}'] = [sha(doc), sha(payload)]
    parent = '<groupId>lab</groupId><artifactId>root</artifactId><version>1.0.0</version>'
    shared = ('<project><modelVersion>4.0.0</modelVersion>' + parent +
              '<packaging>pom</packaging><modules><module>api</module><module>web</module></modules>' +
              '<dependencyManagement><dependencies>' + dependency('lib', '1.1.0') +
              '</dependencies></dependencyManagement></project>')
    files = {'pom.xml': shared}
    requests = {}
    for module in ('api', 'web'):
        path = module + '/pom.xml'
        extra = dependency('lib', '1.1.0').replace('<version>1.1.0</version>', '') if module == 'api' else ''
        files[path] = ('<project><modelVersion>4.0.0</modelVersion><parent>' + parent +
                       '</parent><artifactId>' + module + '</artifactId><dependencies>' +
                       dependency('client', '1.0.0') + extra + '</dependencies></project>')
        requests[path] = ['D lab:client:' + client + '\n' + ('D lab:lib:' + lib + '\n' if extra else '') +
                          'M lab:lib:' + lib + '\n' for client, lib in [('1.0.0', '1.1.0'), ('1.2.0', '1.3.0')]]
    changes = []
    inputs = {key: sha(value.encode()) for key, value in files.items()}
    for path, text in sorted(files.items()):
        before, after = ('1.1.0', '1.3.0') if path == 'pom.xml' else ('1.0.0', '1.2.0')
        pos = text.rindex(before)
        change = {'name': path, 'sha256': inputs[path],
                  'candidate_sha256': sha((text[:pos] + after + text[pos+len(before):]).encode())}
        changes.append({**change, 'edits': [{**change, 'byte_offset': pos, 'before': before, 'after': after}]})
    return {'files': {key: b64encode(text.encode()).decode() for key, text in files.items()}, 'approved': inventory,
            'review': {'kind': 'maven', 'tool': 'Maven', 'inputs': inputs, 'files': changes, 'maven_modules': requests,
                       'targets': {'lab:client': ['1.0.0', '1.2.0'], 'lab:lib': ['1.1.0', '1.3.0']},
                       'research': 'a' * 64, 'expires': (datetime.now(timezone.utc)+timedelta(minutes=20)).isoformat()}}


def rejected(action):
    try:
        action()
    except (ValueError, CalledProcessError):
        return
    raise AssertionError("invalid input allowed")


def exercise(home, checker):
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder).resolve()
        job = fixture(source)

        def solve(doc):
            data = json.dumps(doc).encode()
            return resolve(data, sha(data), checker, home, source)

        result = solve(job)
        require(result['changes'] == job['review']['targets'] and len(result['inventories']) == 2)
        for row in result['inventories'].values():
            require('lab:lib:1.1.0 ' in row['original'] and 'lab:lib:1.3.0 ' in row['candidate'])
        for field, bad in [('holds', ['blocked']), ('expires', '2020-01-01T00:00:00Z'),
                           ('maven_modules', {}), ('files', []), ('matches', [{'conflicts': ['withdrawn']}])]:
            copy = deepcopy(job)
            copy['review'][field] = bad
            rejected(lambda: solve(copy))
        copy = deepcopy(job)
        copy['approved']['lab:client:1.0.0'][1] = '0' * 64
        rejected(lambda: solve(copy))
        rejected(lambda: descriptor(project('lib', '1.0.0', '<profiles/>').encode(), 'lab:lib:1.0.0'))
        rejected(lambda: compare('D lab:lib:1.1.0\n', row['candidate'].encode(), job['approved']))
        return {'fixture': 'inert Maven repository', 'rejected': 8, 'result': result}


if __name__ == '__main__':
    print(json.dumps(exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()), sort_keys=True))
