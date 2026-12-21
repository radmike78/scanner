"""Closed Gradle lock handoff and JDK compilation. No submitted class is run."""
import base64
import ctypes.util
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
import zipfile

import gradle_import
import java_build
from test_project_resolve import approved

sha = java_build.sha


def b64(data):
    return base64.b64encode(data).decode("ascii")


class GradleImport(unittest.TestCase):
    def test_graph(self):
        self.assertEqual(gradle_import.graph(b"lab:lib:1.0.0=compileClasspath,runtimeClasspath\n"), {"lab:lib":"1.0.0"})
        for bad in (b"", b"# private\n", b"lab:lib:1.0.0=runtimeClasspath\n",
                    b"lab:lib:1.0.0=compileClasspath,runtimeClasspath\n"*2):
            with self.assertRaises(ValueError):
                gradle_import.graph(bad)

    def test_reject_incomplete_graph(self):
        for graph in ({"client": {"absent"}}, {"client": set(), "unrelated": set()},
                      {"client": {"lib"}, "lib": {"client"}}):
            with self.assertRaises(ValueError):
                gradle_import.closed_graph({"client"}, graph)
        gradle_import.closed_graph({"client", "service"}, {"client": {"lib"}, "lib": set(), "service": {"lib"}})

    def test_require_exact_edges(self):
        for extra in ("<optional>true</optional>", "<scope>runtime</scope>", ""):
            pom = self.pom("client", "1.0.0", extra)
            with self.assertRaises(ValueError):
                gradle_import.edges(pom, "lab:client:1.0.0", {"lab:lib": "1.0.0" if extra else "1.0.1"})
        self.assertEqual(gradle_import.edges(pom, "lab:client:1.0.0", {"lab:lib": "1.0.0"}), {"lab:lib"})

    @staticmethod
    def pom(name, v, extra=""):
        body = (f"<dependencies><dependency><groupId>lab</groupId><artifactId>lib</artifactId>"
                f"<version>{v}</version>{extra}</dependency></dependencies>") if name == "client" else ""
        return (f"<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId>"
                f"<artifactId>{name}</artifactId><version>{v}</version>{body}</project>").encode()

    def test_candidate(self):
        self.build_candidate(False)

    def test_catalog_and_transitive_candidate(self):
        self.build_candidate(True)

    def build_candidate(self, indirect):
        if not (sys.platform == "linux" and os.geteuid() and shutil.which("java") and ctypes.util.find_library("seccomp")):
            self.skipTest("requires non-root Linux, JDK 21 and libseccomp")
        modules = subprocess.run(["java", "--list-modules"], capture_output=True, timeout=10)
        if not all(m in modules.stdout for m in (b"jdk.compiler@21", b"jdk.jdeps@21")):
            self.skipTest("requires the compiler and javap modules of Java 21")
        before = b"dependencies { implementation 'lab:lib:1.0.0' }"
        lock = b"lab:lib:1.0.0=compileClasspath,runtimeClasspath\nempty=\n"
        if indirect:
            lock = b"lab:client:1.0.0=compileClasspath,runtimeClasspath\n" + lock
            before = b'[versions]\nservice = "1.0.0"\n[libraries]\nlab-client = { module = "lab:client", version.ref = "service" }\n'
        after = before.replace(b"1.0.0", b"1.0.1")
        new_lock = lock.replace(b"1.0.0", b"1.0.1")
        key = gradle_import.CATALOG if indirect else "build.gradle"
        inputs = {key: before, "gradle.lockfile": lock}
        if indirect:
            inputs["build.gradle.kts"] = b"dependencies { implementation(libs.lab.client) }"
        review = dict(kind="maven", tool="Gradle", research=sha(b"fixture"),
                      expires=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat(),
                      targets={"lab:lib":["1.0.0","1.0.1"]}, inputs={k:sha(v) for k,v in inputs.items()},
                      files=[dict(name=key,sha256=sha(before),candidate_sha256=sha(after),
                                  edits=[dict(byte_offset=before.index(b"1.0.0"), before="1.0.0", after="1.0.1")])])
        if indirect:
            review["transitive"] = review["targets"].copy()
            review["targets"]["lab:client"] = ["1.0.0", "1.0.1"]
        files = {}
        pins = {}
        for v in ("1.0.0","1.0.1"):
            libs, external = {}, set()
            for name in (("lib","client") if indirect else ("lib",)):
                symbol = name.title()
                expr = "Lib.value()" if name == "client" else v[-1]
                code = f"package lab; public class {symbol} {{ public static int value(){{return {expr};}} }}".encode()
                classes = java_build.compile_module({f"lab/{symbol}.java":code},libs,external,"21",None)
                stream = io.BytesIO()
                with zipfile.ZipFile(stream,"w") as jar:
                    for path, item in classes.items():
                        jar.writestr(path, item)
                files[name,v] = [self.pom(name, v), stream.getvalue()]
                pins[f"lab:{name}:{v}"] = [sha(item) for item in files[name,v]]
                libs["lib/001.jar"] = stream.getvalue()
                external.update(classes)
        job = dict(review=review,files={k:b64(v) for k,v in inputs.items()},approved=pins,candidate_lock=b64(new_lock))
        with approved(job) as (root,_,pin):
            directory = root / "approved-project"
            directory.chmod(0o700)
            for (name,v),items in files.items():
                dest = directory / "repository/lab" / name / v
                dest.mkdir(parents=True)
                for ext,data in zip(("pom","jar"),items):
                    file = dest / (name+"-"+v+"."+ext)
                    file.write_bytes(data)
                    file.chmod(0o400)
            folders = [p for p in directory.rglob("*") if p.is_dir()]
            for p in [directory,*folders]:
                p.chmod(0o500)
            try:
                app = b"public class Main { public static void main(String[] args){ System.out.println(lab.Lib.value());} }"
                if indirect:
                    app = app.replace(b"lab.Lib", b"lab.Client")
                req = dict(job_sha256=pin,entry="Main",sources={"src/main/java/Main.java":b64(app)})
                script = Path(__file__).with_name("application_build.py").resolve()
                r = subprocess.run([sys.executable,"-IB",script],cwd=root,input=json.dumps(req).encode(),
                                   capture_output=True,timeout=145)
                self.assertEqual(r.returncode,0,r.stderr)
                output = json.loads(r.stdout)
                self.assertEqual(output["resolution"]["lock_sha256"],sha(new_lock))
                for n, name in enumerate(("client","lib") if indirect else ("lib",), 1):
                    self.assertEqual(output["files"][f"lib/{n:03}.jar"], b64(files[name,"1.0.1"][1]))
                with zipfile.ZipFile(io.BytesIO(base64.b64decode(output["files"]["application.jar"]))) as jar:
                    self.assertIn("Main.class",jar.namelist())
            finally:
                for p in [directory,*folders]:
                    p.chmod(0o700)
