"""Exercise admission and native regeneration with only inert, synthetic test data."""
import base64
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy/evaluation"))
import gradle_lock as preparer
sys.path.pop(0)

IMAGE = "sha256:" + "7"*64


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def lock(version):
    return ("".join(f"lab:{name}:{version}=compileClasspath,runtimeClasspath\n"
                    for name in ("client", "lib")) + "empty=\n").encode()


class Prepare(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.fd)
        text = b"dependencies { implementation 'lab:client:1.0.0' }"
        sources = {"build.gradle": text, "gradle.lockfile": lock("1.0.0")}
        pair = ["1.0.0", "1.0.1"]
        row = dict(name="build.gradle", sha256=sha(text), candidate_sha256=sha(text.replace(b"1.0.0", b"1.0.1")),
                   edits=[dict(byte_offset=text.index(b"1.0.0"), before=pair[0], after=pair[1])])
        review = dict(tool="Gradle", kind="maven", gradle_import=True, files=[row], research="f"*64,
                      inputs={k:sha(v) for k,v in sources.items()}, transitive={"lab:lib":pair},
                      targets={"lab:client":pair, "lab:lib":pair},
                      expires=(dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=10)).isoformat())
        self.request = dict(review=review, files={n:base64.b64encode(data).decode() for n,data in sources.items()},
                            approved={})
        for version in pair:
            for name in ("client", "lib"):
                dep = (f"<dependencies><dependency><groupId>lab</groupId><artifactId>lib</artifactId>"
                       f"<version>{version}</version></dependency></dependencies>") if name == "client" else ""
                pom = (f"<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId><artifactId>{name}</artifactId>"
                       f"<version>{version}</version>{dep}</project>").encode()
                target = root / "repository/lab" / name / version
                target.mkdir(parents=True)
                for parent in [target, *list(target.parents)[:3]]:
                    parent.chmod(0o700)
                archive = io.BytesIO()
                with zipfile.ZipFile(archive, "w") as z:
                    z.writestr("lab/" + name.title() + ".class", b"\xca\xfe\xba\xbe\0\0\0=" + version.encode())
                pins = []
                for suffix, raw in (("pom", pom), ("jar", archive.getvalue())):
                    path = target / f"{name}-{version}.{suffix}"
                    path.write_bytes(raw)
                    path.chmod(0o600)
                    pins.append(sha(raw))
                self.request["approved"][f"lab:{name}:{version}"] = pins
        self.pin = self.save()
        (root / "init.gradle").write_text("must never travel")

    def save(self):
        raw = json.dumps(self.request).encode()
        path = self.root / "gradle-request.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        return sha(raw)

    def test_controls(self):
        def execute(command, stdin, stdout, **kwargs):
            self.assertIn(IMAGE, command)
            for flag in ("--network=none", "--read-only", "--cap-drop=all", "--pull=never",
                         "--pids-limit=96", "--memory=1g", "--offline", "--write-locks"):
                self.assertIn(flag, command)
            with tarfile.open(fileobj=stdin) as archive:
                self.assertEqual(archive.extractfile("build.gradle").read(), preparer.BUILD)
                self.assertEqual(archive.extractfile("after/roots.txt").read(), b"lab:client:1.0.1\n")
                self.assertEqual(len(archive.getnames()), 12)
                self.assertNotIn("init.gradle", archive.getnames())
            stdout.write(lock("1.0.0") + preparer.SEPARATOR + lock("1.0.1"))

        with patch.object(preparer.subprocess, "run", side_effect=execute):
            self.assertEqual(preparer.generate(self.fd, self.pin, IMAGE), lock("1.0.1"))

    def test_reject(self):
        with patch.object(preparer.subprocess, "run") as run:
            with self.assertRaises(RuntimeError):
                preparer.generate(self.fd, "a"*64, IMAGE)
            with self.assertRaises(RuntimeError):
                preparer.generate(self.fd, self.pin, "gradle:latest")
            self.request["approved"]["lab:client:1.0.1"][1] = "3"*64
            with self.assertRaises(RuntimeError):
                preparer.generate(self.fd, self.save(), IMAGE)
            run.assert_not_called()

    def test_reject_unreviewed_native_result(self):
        def change(*args, stdout, **kwargs):
            stdout.write(lock("1.0.0") + preparer.SEPARATOR + lock("1.0.2"))
        with patch.object(preparer.subprocess, "run", side_effect=change), self.assertRaises(RuntimeError):
            preparer.generate(self.fd, self.pin, IMAGE)

    @unittest.skipUnless(os.getenv("KRINO_GRADLE_TEST_ZIP"), "set KRINO_GRADLE_TEST_ZIP for isolated fixture test")
    def test_native_synthetic_only(self):
        # No job, build script, cache or repository outside this test is accepted.
        archive = Path(os.environ["KRINO_GRADLE_TEST_ZIP"])
        self.assertEqual(sha(archive.read_bytes()), "bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531")
        with zipfile.ZipFile(archive) as z:
            z.extractall(self.root)
        work = self.root / "fixture"
        work.mkdir()
        graphs = preparer.importer.reviewed_graphs(self.request)
        payload = preparer.transfer(self.fd, self.request, graphs[:2], graphs[2])
        env = {"PATH":"/usr/bin:/bin", "HOME":str(work), "GRADLE_USER_HOME":str(work / "home"),
               "JAVA_OPTS":f"-Duser.home={work} -Djava.io.tmpdir={work}"}
        subprocess.run(["tar", "-xf", "-"], input=payload.getvalue(), cwd=work, env=env, check=True, timeout=10)
        subprocess.run(["/bin/sh", self.root/"gradle-8.14.3/bin/gradle", *preparer.GRADLE],
                       cwd=work, env=env, check=True, timeout=120)
        for name, graph in zip(("before", "after"), graphs[:2]):
            self.assertEqual(preparer.importer.graph((work/name/"gradle.lockfile").read_bytes()), graph)
