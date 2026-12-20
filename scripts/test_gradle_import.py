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

    def test_candidate(self):
        if not (sys.platform == "linux" and os.geteuid() and shutil.which("java") and ctypes.util.find_library("seccomp")):
            self.skipTest("requires non-root Linux, JDK 21 and libseccomp")
        modules = subprocess.run(["java", "--list-modules"], capture_output=True, timeout=10)
        if not all(m in modules.stdout for m in (b"jdk.compiler@21", b"jdk.jdeps@21")):
            self.skipTest("requires the compiler and javap modules of Java 21")
        before = b"dependencies { implementation 'lab:lib:1.0.0' }"
        lock = b"lab:lib:1.0.0=compileClasspath,runtimeClasspath\nempty=\n"
        after = before.replace(b"1.0.0", b"1.0.1")
        new_lock = lock.replace(b"1.0.0", b"1.0.1")
        inputs = {"build.gradle": before, "gradle.lockfile":lock}
        review = dict(kind="maven", tool="Gradle", research=sha(b"fixture"),
                      expires=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat(),
                      targets={"lab:lib":["1.0.0","1.0.1"]}, inputs={k:sha(v) for k,v in inputs.items()},
                      files=[dict(name="build.gradle",sha256=sha(before),candidate_sha256=sha(after),
                                  edits=[dict(byte_offset=before.index(b"1.0.0"), before="1.0.0", after="1.0.1")])])
        files = {}
        pins = {}
        for v in ("1.0.0","1.0.1"):
            code = b"package lab; public class Lib { public static int value(){return " + v[-1:].encode()+b";} }"
            classes = java_build.compile_module({"lab/Lib.java":code},{},set(),"21",None)
            stream = io.BytesIO()
            with zipfile.ZipFile(stream,"w") as jar:
                jar.writestr("lab/Lib.class",classes["lab/Lib.class"])
            pom = f"<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId><artifactId>lib</artifactId><version>{v}</version></project>".encode()
            files[v] = [pom,stream.getvalue()]
            pins["lab:lib:"+v] = [sha(item) for item in files[v]]
        job = dict(review=review,files={k:b64(v) for k,v in inputs.items()},approved=pins,candidate_lock=b64(new_lock))
        with approved(job) as (root,_,pin):
            directory = root / "approved-project"
            directory.chmod(0o700)
            for v,items in files.items():
                dest = directory / "repository/lab/lib" / v
                dest.mkdir(parents=True)
                for ext,data in zip(("pom","jar"),items):
                    file = dest / ("lib-"+v+"."+ext)
                    file.write_bytes(data)
                    file.chmod(0o400)
            folders = [p for p in directory.rglob("*") if p.is_dir()]
            for p in [directory,*folders]:
                p.chmod(0o500)
            try:
                app = b"public class Main { public static void main(String[] args){ System.out.println(lab.Lib.value());} }"
                req = dict(job_sha256=pin,entry="Main",sources={"src/main/java/Main.java":b64(app)})
                script = Path(__file__).with_name("application_build.py").resolve()
                r = subprocess.run([sys.executable,"-IB",script],cwd=root,input=json.dumps(req).encode(),
                                   capture_output=True,timeout=145)
                self.assertEqual(r.returncode,0,r.stderr)
                output = json.loads(r.stdout)
                self.assertEqual(output["resolution"]["lock_sha256"],sha(new_lock))
                self.assertEqual(output["files"]["lib/001.jar"],b64(files["1.0.1"][1]))
                with zipfile.ZipFile(io.BytesIO(base64.b64decode(output["files"]["application.jar"]))) as jar:
                    self.assertIn("Main.class",jar.namelist())
            finally:
                for p in [directory,*folders]:
                    p.chmod(0o700)
