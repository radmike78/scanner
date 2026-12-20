"""Build and exercise fixed Java fixtures offline. Never executes submitted code."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
LIBRARIES = '3d60550ee0e786aea90e202c0c7af679ac6ffa04cef5f5d066fb4c95d64e915b'
JAVA = ['java', '-Xmx128m', '-XX:ActiveProcessorCount=2', '-Duser.language=en', '-Duser.country=US']
OLD = ('1.0.0', '1.1.0')
NEW = ('1.2.0', '1.3.0')
PHASES = ('original', 'candidate', 'restart', 'negative', 'recovery')
EXPECTED = [325, 0, 30078, 7200000075]


def require(ok):
    if not ok:
        raise ValueError("Maven trial output failed verification")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit=65536):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit and info.st_nlink == 1)
        data = f.read(limit + 1)
        require(len(data) == info.st_size)
        return data


def write(path, data):
    with path.open('xb') as f:
        f.write(data)
        os.fchmod(f.fileno(), 0o400)


def classpath(home):
    # Pin the exact name and SHA-256 of every JAR used by the resolver.
    lib = home / 'lib'
    require(not lib.is_symlink() and os.pathsep not in str(lib))
    names = []
    for path in lib.iterdir():
        if path.suffix.lower() == '.jar':
            require(len(names) < 51 and os.pathsep not in path.name)
            names.append(path)
    names.sort()
    inventory = ''.join(f'{p.name} {sha(read(p, 10 << 20))}\n' for p in names)
    require(len(names) == 51 and sha(inventory.encode('ascii')) == LIBRARIES)
    return os.pathsep.join(map(str, names))


def run(work, command, data=b'', *, check=True):
    return subprocess.run(command, cwd=work, input=data, capture_output=True, timeout=30, check=check,
                          env={'PATH': os.environ['PATH'], 'HOME': str(work), 'LANG': 'C'})


def compile_fixture(work, mode, classname, inputs):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = Path(tmp)
        folder = root / 'inputs' / 'lab'
        folder.mkdir(parents=True)
        for name, bytecode in inputs.items():
            write(folder / (name + '.class'), bytecode)
        run(root, [*JAVA, '-cp', 'inputs', HERE / 'java_compile.java', mode])
        source = read(root / (classname+'.java'))
        compiled = read(root / 'compiled' / 'lab' / (classname+'.class'))
        require(compiled.startswith(bytes.fromhex('cafebabe')))
        return source, compiled


def jar(classes, executable=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        if executable:
            archive.writestr(zipfile.ZipInfo('META-INF/MANIFEST.MF'),
                             b'Manifest-Version: 1.0\r\nMain-Class: lab.Ledger\r\n\r\n')
        for name, data in sorted(classes.items()):
            archive.writestr(zipfile.ZipInfo('lab/' + name + '.class'), data)
    return buf.getvalue()


def dependency(name, version):
    return ('<dependency><groupId>lab</groupId><artifactId>' + name + '</artifactId>'
            '<version>' + version + '</version></dependency>')


def project(name, version, extra=''):
    return ('<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId><artifactId>'
            + name + '</artifactId><version>' + version + '</version>' + extra + '</project>')


def pom(pair):
    return project('ledger', '1.0.0',
                   '<dependencyManagement><dependencies>' + dependency('lib', pair[1])
                   + '</dependencies></dependencyManagement><dependencies>' + dependency('client', pair[0])
                   + '</dependencies>')


def fixture(work, repo):
    # The direct client's POM requests the old library in both versions.
    # Only the reviewed management pin can select its replacement.
    rows, classes, sources = {}, {}, {}
    for name, classname, versions in [('lib', 'Amount', (OLD[1], NEW[1])),
                                     ('client', 'Client', (OLD[0], NEW[0]))]:
        for version in versions:
            key = f'{name}:{version}'
            deps = {} if name == 'lib' else {'Amount': classes['lib:' + OLD[1]]}
            source, bytecode = compile_fixture(work, key, classname, deps)
            sources[key], classes[key] = sha(source), bytecode
            folder = repo / 'lab' / name / version
            folder.mkdir(parents=True)
            dep = '<dependencies>' + dependency('lib', OLD[1]) + '</dependencies>' if deps else ''
            descriptor = project(name, version, dep).encode('ascii')
            archive = jar({classname: bytecode})
            write(folder / f'{name}-{version}.pom', descriptor)
            write(folder / f'{name}-{version}.jar', archive)
            rows[key] = f'lab:{key} {sha(descriptor)} {sha(archive)}\n'
    return rows, classes, sources


def resolve(work, home, repo, rows):
    cmd = [*JAVA, '-cp', classpath(home), HERE / 'java_resolve.java', repo]
    results = {'approved': {row.split()[0]: row.split()[1:] for row in rows.values()},
               'original_pom': pom(OLD), 'candidate_pom': pom(NEW)}
    for phase, (client, lib) in [('original', OLD), ('candidate', NEW), ('recovery', OLD)]:
        data = f'D lab:client:{client}\nM lab:lib:{lib}\n'
        actual = run(work, cmd, data.encode('ascii')).stdout.decode('ascii')
        require(actual == rows['client:' + client] + rows['lib:' + lib])
        results[phase], results[phase + '_request'] = actual, data
    for invalid in [b'D lab:client:1.0.0\nM lab:lib:1.3.9\n', b'D lab:client:LATEST\n']:
        refused = run(work, cmd, invalid, check=False)
        require(refused.returncode == 1 and not refused.stdout and b'Offline Maven resolution failed' in refused.stderr)
    # Cross-check exact source edits, direct and transitive pins, native
    # requests and both lock hashes against the shared project planner.
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'TMPDIR', 'GOCACHE', 'GOPATH', 'GOMODCACHE', 'GOMAXPROCS')
           if k in os.environ}
    env.update(GOPROXY='off', GOTOOLCHAIN='local', GOWORK='off', GOENV='off', KRINO_MAVEN_TRIAL=json.dumps(results))
    if 'KRINO_JAVA_CHECK' in os.environ:
        require(os.environ['KRINO_JAVA_CHECK'] == '/opt/krino/plan.test')
        check = [str(HERE.parent / 'plan.test'), '-test.run', '^TestJavaNativeTrial$', '-test.v']
        cwd = work
    else:
        check = ['go', 'test', '-count=1', './pkg/plan', '-run', '^TestJavaNativeTrial$', '-v']
        cwd = HERE.parent
    checked = subprocess.run(check, env=env, cwd=cwd, capture_output=True, check=True, timeout=180)
    require(b'--- PASS: TestJavaNativeTrial ' in checked.stdout)
    return results


def build(work, classes, mode, versions):
    chosen = {'Client': classes['client:' + versions[0]], 'Amount': classes['lib:' + versions[1]]}
    source, code = compile_fixture(work, mode, 'Ledger', chosen)
    return source, jar({'Ledger': code, **chosen}, executable=True)


def exercise_phase(work, phase, raw, known, evidence):
    # Stage a fresh process image for every phase. Recovery uses the sealed
    # baseline bytes, never a rebuild from a possibly changed repository.
    require(raw == known)
    image = work / (phase + '.jar')
    write(image, raw)
    require(read(image) == known)
    lines = run(work, [*JAVA, '-jar', image]).stdout.decode('ascii').splitlines()
    require(len(lines) == 6 and read(image) == known)
    original = phase in ('original', 'recovery')
    label = 'original' if original else 'candidate'
    pair = OLD if original else NEW
    require(tuple(lines[:2]) == pair)
    values = list(map(int, lines[2:]))
    require(values == ([200, *EXPECTED[1:]] if phase == 'negative' else EXPECTED))
    return {'jar_sha256': sha(raw), 'lock_sha256': sha(evidence[label].encode('ascii')),
            'pom_sha256': sha(evidence[label + '_pom'].encode('ascii')),
            'client': pair[0], 'lib': pair[1], 'passed': values == EXPECTED,
            'transactions': len(values), 'observed_cents': values}


def trial(work, home):
    repo = work / 'repo'
    rows, classes, sources = fixture(work, repo)
    evidence = resolve(work, home, repo, rows)
    src, original = build(work, classes, 'normal', OLD)
    source, candidate = build(work, classes, 'normal', NEW)
    alternate, broken = build(work, classes, 'negative', NEW)
    require(src == source != alternate and len({original, candidate, broken}) == 3)
    require((source, candidate) == build(work, classes, 'normal', NEW))
    images = {'original': original, 'candidate': candidate, 'negative': broken}
    saved = work / 'sealed.jar'
    write(saved, original)
    phases = {}
    for name in PHASES:
        expected = images[{'restart': 'candidate', 'recovery': 'original'}.get(name, name)]
        actual = read(saved) if name == 'recovery' else expected
        phases[name] = exercise_phase(work, name, actual, expected, evidence)
    require(phases['original'] == phases['recovery'] and phases['candidate'] == phases['restart'])
    report = {'schema': 'krino.java-trial/v1', 'scope': 'controlled Java fixture',
              'phases': phases, 'quarantined': ['negative'], 'security': 'unverified', 'release': False,
              'maven_libraries': LIBRARIES, 'plan': evidence, 'dependency_sources': sources,
              'source_sha256': sha(source), 'negative_source_sha256': sha(alternate),
              'resolver_rejections': ['missing-managed-version', 'dynamic-version'],
              'candidate_reproduced': True,
              'jdk': run(work, [*JAVA, '--version']).stdout.decode('ascii').splitlines()[0]}
    return report, images


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def validate(report, root):
    require(report['schema'] == 'krino.java-trial/v1' and report['scope'] == 'controlled Java fixture')
    require(report['security'] == 'unverified' and report['release'] is False)
    require(report['quarantined'] == ['negative'] and report['candidate_reproduced'] is True)
    require(report['maven_libraries'] == LIBRARIES and report['source_sha256'] != report['negative_source_sha256'])
    plan = report['plan']
    require(plan['original'] == plan['recovery'] and plan['original_request'] == plan['recovery_request'])
    phases = report['phases']
    require(set(phases) == set(PHASES) and phases['candidate'] == phases['restart']
            and phases['original'] == phases['recovery'])
    require(len({row['jar_sha256'] for row in phases.values()}) == 3)
    for phase in PHASES:
        row = phases[phase]
        version = OLD if phase in ('original', 'recovery') else NEW
        label = 'original' if version == OLD else 'candidate'
        client, lib = version
        require(plan[label + '_request'] == f'D lab:client:{client}\nM lab:lib:{lib}\n')
        expected_lock = ''
        for name in ('lab:client:' + client, 'lab:lib:' + lib):
            pom_sha, jar_sha = plan['approved'][name]
            expected_lock += f'{name} {pom_sha} {jar_sha}\n'
        require(plan[label] == expected_lock and row['lock_sha256'] == sha(expected_lock.encode('ascii')))
        require(plan[label + '_pom'] == pom(version) and row['pom_sha256'] == sha(pom(version).encode('ascii')))
        require((row['client'], row['lib']) == version and row['transactions'] == len(EXPECTED))
        require(row['passed'] is (phase != 'negative'))
        require(row['observed_cents'] == (EXPECTED if row['passed'] else [200, *EXPECTED[1:]]))
        if phase not in ('recovery', 'restart'):
            require(row['jar_sha256'] == sha(read(root / (phase + '.jar'))))


def verify(output, pin):
    """Check an offline pinned receipt without loading any delivered classes."""
    output = Path(output)
    require(output.resolve(strict=True) == output)
    expected = {'original.jar', 'candidate.jar', 'negative.jar', 'trial.json', 'trial.sig', 'trial.der'}
    for f in output.iterdir():
        require(f.name in expected)
        expected.remove(f.name)
    require(not expected)
    pub = read(output / 'trial.der', 44)
    require(sha(pub) == pin and len(pub) == 44 and pub.startswith(bytes.fromhex('302a300506032b6570032100')))
    sig = read(output / 'trial.sig', 64)
    require(len(sig) == 64)
    raw = read(output / 'trial.json', 16384)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(root / 'key', pub)
        write(root / 'statement', raw)
        write(root / 'sig', sig)
        run(root, ['openssl', 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', 'key',
                   '-rawin', '-in', 'statement', '-sigfile', 'sig'])
    report = json.loads(raw)
    require(canonical(report) == raw)
    validate(report, output)
    return {'pin': pin, 'evidence_sha256': sha(raw), 'report': report}


def exercise(home, output):
    """Run only the controlled sources and publish a new local evidence directory."""
    home = Path(home).resolve(strict=True)
    output = Path(output)
    info = output.parent.stat()
    require(output.parent.resolve(strict=True) == output.parent and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700 and not os.path.lexists(output))
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir=output.parent) as stage:
        work = Path(tmp)
        report, jars = trial(work, home)
        dest = Path(stage) / 'receipt'
        dest.mkdir(mode=0o700)
        for name, data in jars.items():
            write(dest / (name + '.jar'), data)
        write(dest / 'trial.json', canonical(report))
        # One ephemeral engineering key, generated after the test process exits.
        run(work, ['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', 'lab.key'])
        pub = run(work, ['openssl', 'pkey', '-in', 'lab.key', '-pubout', '-outform', 'DER']).stdout
        write(dest / 'trial.der', pub)
        sig = run(work, ['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', 'lab.key',
                        '-in', dest / 'trial.json']).stdout
        write(dest / 'trial.sig', sig)
        result = verify(dest, sha(pub))
        require(not os.path.lexists(output))
        dest.rename(output)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('home', type=Path, nargs='?')
    parser.add_argument('--evidence', type=Path)
    parser.add_argument('--verify', type=Path)
    parser.add_argument('--pin')
    args = parser.parse_args()
    os.umask(0o077)
    if args.verify is not None:
        require(args.pin and args.home is None and args.evidence is None)
        result = verify(args.verify, args.pin)
    else:
        require(args.pin is None and args.home)
        if args.evidence is not None:
            result = exercise(args.home, args.evidence)
        else:
            with tempfile.TemporaryDirectory() as tmp:
                result = exercise(args.home, Path(tmp) / 'receipt')
    sys.stdout.buffer.write(canonical(result))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise SystemExit("Controlled Java trial rejected. No release authorization.") from None
