"""Run a private, offline Maven resolution exercise with inert fixture JARs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


def require(ok):
    if not ok:
        raise ValueError("Maven trial output failed verification")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture(repo, name, version):
    folder = repo / 'lab' / name / version
    folder.mkdir(parents=True)
    pom = folder / f'{name}-{version}.pom'
    jar = folder / f'{name}-{version}.jar'
    client = name == 'client'
    dep = ('<dependencies><dependency><groupId>lab</groupId><artifactId>lib</artifactId>'
           '<version>1.1.0</version></dependency></dependencies>' if client else '')
    pom.write_text(f'<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId>'
                   f'<artifactId>{name}</artifactId><version>{version}</version>{dep}</project>')
    with zipfile.ZipFile(jar, 'x') as archive:
        archive.writestr(zipfile.ZipInfo(f'{name}.txt'), version.encode('ascii'))
    return jar, f'lab:{name}:{version} {digest(pom)} {digest(jar)}\n'


def trial(work, home):
    java = ['java', '-Xmx128m', '-XX:ActiveProcessorCount=2', '-cp']
    lib = home / 'lib'
    require((lib / 'maven-resolver-provider-3.9.11.jar').is_file())
    repo = work / 'repo'
    approved = {(name, v): fixture(repo, name, v)
                for name, versions in [('client', ('1.0.0', '1.2.0')), ('lib', ('1.1.0', '1.3.0'))]
                for v in versions}
    app = work / 'App.java'
    app.write_text("""
class App {
    public static void main(String[] args) throws Exception {
        for (String name : new String[]{"client", "lib"}) {
            try (var stream = App.class.getResourceAsStream("/" + name + ".txt")) {
                System.out.write(stream.readAllBytes());
            }
            System.out.println();
        }
    }
}
""")
    resolver = java + [str(lib / '*'), Path(__file__).resolve().with_name('java_resolve.java'), repo]

    def run(command, data=b''):
        return subprocess.run(command, cwd=work, input=data, capture_output=True, timeout=30,
                              env={'PATH': os.environ['PATH'], 'HOME': str(work), 'LANG': 'C'})

    locks = []
    results = {"approved": {row.split()[0]: row.split()[1:] for _, row in approved.values()}}
    for phase, client, transitive in [('original', '1.0.0', '1.1.0'),
                                      ('candidate', '1.2.0', '1.3.0'),
                                      ('recovery', '1.0.0', '1.1.0')]:
        data = f'D lab:client:{client}\nM lab:lib:{transitive}\n'.encode('ascii')
        result = run(resolver, data)
        chosen = [approved['client', client], approved['lib', transitive]]
        require(result.returncode == 0)
        require(result.stdout == ''.join(row for _, row in chosen).encode('ascii'))
        results[phase] = result.stdout.decode("ascii")
        results[phase + "_request"] = data.decode("ascii")
        locks.append(hashlib.sha256(result.stdout).hexdigest())
        test = run(java + [os.pathsep.join(str(jar) for jar, _ in chosen), app])
        require(test.returncode == 0 and test.stdout == f'{client}\n{transitive}\n'.encode('ascii'))
        print(phase, client, transitive, locks[-1])
    require(locks[0] == locks[2] and locks[0] != locks[1])
    for data in [b'D lab:client:1.0.0\nM lab:lib:1.3.9\n', b'D lab:client:LATEST\n']:
        rejected = run(resolver, data)
        require(rejected.returncode != 0 and not rejected.stdout)
    subprocess.run(["go", "test", "-count=1", "./pkg/plan", "-run", "^TestJavaNativeTrial$", "-v"],
                   env={**os.environ, "GOPROXY": "off", "KRINO_MAVEN_TRIAL": json.dumps(results)},
                   cwd=Path(__file__).resolve().parents[1], check=True, timeout=180)
    print("Offline Maven fixture locks, classpath resources, restoration and two holds verified.")


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        trial(Path(tmp), Path(sys.argv[1]).resolve(strict=True))
