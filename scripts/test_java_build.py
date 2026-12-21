"""Tests for offline Maven assembly. Only the built-in test class may run."""
import base64
import ctypes.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
import zipfile

import java_build as builder

HERE = Path(__file__).resolve().parent


def archive(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as jar:
        for path, raw in entries.items():
            jar.writestr(path, raw)
    return stream.getvalue()


def model(properties):
    return base64.b64encode(f"<project><properties>{properties}</properties></project>".encode())


class JavaBuild(unittest.TestCase):
    def test_scope(self):
        a = "api/src/main/java/shop/Item.java"
        b = "web/src/main/java/shop/App.java"
        poms = {"api/pom.xml": model(""), "web/pom.xml": model("")}
        sources = {a: b"package shop; class Item {}", b: b"package shop; public class App {}"}
        groups, chosen = builder.group_sources(sources, poms, poms, "shop.App")
        self.assertEqual(chosen, "web/pom.xml")
        self.assertEqual(groups[chosen], {"shop/App.java": sources[b]})
        for bad in ({a: sources[a]}, {b: sources[b]}, {**sources, "web/pom.xml": b"edited"},
                    {**sources, "../wrong.java": b"invalid"},
                    {**sources, "api/src/main/java/shop/Bad.java": b"client_secret='test'"},
                    {**sources, "api/src/main/java/shop/App.java": sources[b]}):
            with self.assertRaises(ValueError):
                builder.group_sources(bad, poms, poms, "shop.App")
        with self.assertRaises(ValueError):
            builder.group_sources(sources, poms, poms, "shop.App\r\nInjected: bad")

    def test_release(self):
        legacy = model("<maven.compiler.source>1.8</maven.compiler.source>"
                       "<maven.compiler.target>8</maven.compiler.target>")
        self.assertEqual(builder.release({"pom.xml": legacy}), "8")
        with self.assertRaises(ValueError):
            builder.release({"pom.xml": model("<maven.compiler.release>1.8</maven.compiler.release>")})
        old = model("<maven.compiler.release>17</maven.compiler.release>")
        new = model("<java.version>21</java.version>")
        self.assertEqual(builder.release({"pom.xml": old}), "17")
        with self.assertRaises(ValueError):
            builder.release({"pom.xml": old, "api/pom.xml": new})

    def test_library_scope(self):
        plain = {"lab/Api.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x41x"}
        for name, data in [
                ("../escape.class", b"x"), ("META-INF/services/com.sun.source.util.Plugin", b"example"),
                ("META-INF/MANIFEST.MF", b"Class-Path: file:/not/approved.jar\r\n"),
                ("META-INF/MANIFEST.MF", b"Launcher-Agent-Class: Bad\r\n"),
                ("payload.jar", b"zip"), ("jdk/Override.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x41x")]:
            with self.assertRaises(ValueError):
                builder.inspect_archive(archive({**plain, name: data}), set(), [0, 0])
        with self.assertRaises(ValueError):
            builder.inspect_archive(archive(plain), set(plain), [0, 0])
        with self.assertRaises(ValueError):
            builder.inspect_archive(archive(plain), set(), [8192, 0])

    def test_archive_deterministic(self):
        compiled = {"ui/Checkout.class": b"fixture", "app/Api.class": b"secondary"}
        libs = [f"lib/{n:03}.jar" for n in range(32)]
        data = builder.application(compiled, "ui.Checkout", libs)
        self.assertEqual(data, builder.application(dict(reversed(list(compiled.items()))), "ui.Checkout", libs))
        with zipfile.ZipFile(io.BytesIO(data)) as jar:
            raw = jar.read("META-INF/MANIFEST.MF")
            self.assertTrue(all(len(row) <= 70 for row in raw.splitlines()))
            self.assertIn(b"Class-Path: " + " ".join(libs).encode(), raw.replace(b"\r\n ", b""))

    def test_no_diagnostic_disclosure(self):
        with self.assertRaisesRegex(ValueError, "^Application assembly held[.]$"):
            builder.build({}, {}, {}, "private.Main")

    def test_bounded_compilation(self):
        if not (sys.platform == "linux" and os.geteuid() and shutil.which("java") and ctypes.util.find_library("seccomp")):
            self.skipTest("requires non-root Linux, JDK 21 and libseccomp")
        modules = subprocess.run(["java", "--list-modules"], capture_output=True, timeout=10)
        if not all(m in modules.stdout for m in (b"jdk.compiler@21", b"jdk.jdeps@21")):
            self.skipTest("requires the compiler and javap modules of Java 21")
        run = subprocess.run([sys.executable, "-IB", "-c", NATIVE, str(HERE)], capture_output=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, b"fixture verified\n")


NATIVE = r"""
import shutil,sys,tempfile
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import java_build as b
from java_trial import run
b.private_worker(b.require)
source = {'demo/App.java': b'package demo; public class App { public static void main(String[] args) { System.out.println(275); } }'}
def package(level='21'):
    compiled = b.compile_module(source, {}, set(), level, 'demo.App')
    return b.application(compiled, 'demo.App', [])
raw = package()
b.require(package() == raw)
if (Path(shutil.which("java")).resolve().parents[1]/"lib/ct.sym").is_file():
    legacy = package('8')
    b.require(legacy != raw)
    with b.zipfile.ZipFile(b.io.BytesIO(legacy)) as jar:
        b.require(int.from_bytes(jar.read('demo/App.class')[6:8], 'big') == 52)
else:
    try:
        package('8')
    except ValueError:
        pass
    else:
        raise AssertionError('legacy target accepted without platform signatures')
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    b.write(root/'application.jar', raw)
    b.require(run(root, [*b.JAVA,'-jar','application.jar']).stdout == b'275\n')
for code in [b'package demo; class App {}', b'package demo; class App { missing dependency; }']:
    try:
        b.compile_module({'demo/App.java': code}, {}, set(), '21', 'demo.App')
    except ValueError:
        continue
    raise AssertionError('invalid candidate passed')
print('fixture verified')
"""


if __name__ == "__main__":
    unittest.main()
