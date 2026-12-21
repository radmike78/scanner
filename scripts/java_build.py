"""Construct an offline Java candidate. No submitted build logic or classes run here."""
import base64
import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

import java_project
from java_trial import JAVA, read, require, sha, write
from maven_project_worker import check_repository, fingerprints
from node_isolation import private_worker
from project_resolve import invalid_number, read_job, sealed, unique


PRIVATE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|(?:https?|git[+]https)://[^/\s]{1,256}@"
                     rb"|(?:_authtoken|_password|client_secret|aws_secret_access_key)[\s\x22\x27]*[:=]", re.I)

IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,95}"
QUALIFIED = re.compile(IDENT + r"(?:[.]" + IDENT + r"){0,20}")
SOURCE = re.compile(r"(?:" + IDENT + "/){0,20}" + IDENT + r"[.]java")
CLASS = re.compile(r"(?:[A-Za-z_$][A-Za-z0-9_$]{0,127}/){0,32}[A-Za-z_$][A-Za-z0-9_$]{0,127}[.]class")
MAIN = re.compile(rb"public static (?:final )?(?:synchronized )?void main\(java\.lang\.String(?:\[\]|\.\.\.)\)"
                  rb"(?: throws [^;\r\n]+)?;\s+descriptor: \(\[Ljava/lang/String;\)V")
METADATA = re.compile(r"META-INF/(?:LICENSE|NOTICE|DEPENDENCIES)(?:[.]txt)?|"
                      r"META-INF/maven/[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+/pom[.](?:xml|properties)")


def release(candidate):
    # Build for one explicit, consistent JDK level. Do not emulate profiles.
    levels = set()
    for encoded in candidate.values():
        data = base64.b64decode(encoded, validate=True)
        require(b"<!DOCTYPE" not in data)
        pom = ET.fromstring(data)
        for prop in pom.findall("{*}properties/*"):
            name = prop.tag.rsplit("}", 1)[-1]
            value = prop.text.strip()
            if name in ("maven.compiler.release", "java.version", "maven.compiler.target", "maven.compiler.source"):
                # Legacy Maven source/target spelling. javac --release only
                # accepts "8". Do not accept "1.8" as a literal --release.
                if name != "maven.compiler.release" and value == "1.8":
                    value = "8"
                require(value in {"8", "11", "17", "21"})
                levels.add(value)
            if name == "project.build.sourceEncoding":
                require(value.upper() == "UTF-8")
    require(len(levels) <= 1)
    return next(iter(levels), "21")


def group_sources(sources, poms, modules, entry):
    require(isinstance(entry, str) and len(entry) <= 180 and QUALIFIED.fullmatch(entry))
    require(isinstance(sources, dict) and 0 < len(sources) <= 256)
    groups = {module: {} for module in modules}
    prefixes = {module.removesuffix("pom.xml") + "src/main/java/": module for module in modules}
    require(len(prefixes) == len(groups) and 0 < len(groups) <= 16)
    total = 0
    for label, data in sources.items():
        require(isinstance(label, str) and len(label) <= 240 and isinstance(data, bytes))
        require(0 < len(data) <= 256 << 10 and b"\x00" not in data)
        total += len(data)
        require(total <= 2 << 20)
        if label in poms:
            require(data == base64.b64decode(poms[label], validate=True))
            continue
        prefix, = [k for k in prefixes if label.startswith(k)]
        name = label.removeprefix(prefix)
        require(SOURCE.fullmatch(name))
        require(not PRIVATE.search(data))
        data.decode("utf-8")
        groups[prefixes[prefix]][name] = data
    require(all(groups.values()))
    selected, = [module for module, files in groups.items() if entry.replace(".", "/") + ".java" in files]
    return groups, selected


def manifest_safe(data):
    # Forbid folded lines, agent declarations, classpath extensions, etc.
    require(len(data) <= 16384)
    allowed = {"manifest-version", "created-by", "build-jdk", "build-jdk-spec", "built-by", "archiver-version",
               "automatic-module-name", "implementation-title", "implementation-version", "implementation-vendor",
               "specification-title", "specification-version", "specification-vendor"}
    seen = set()
    for line in data.decode("ascii").replace("\r\n", "\n").split("\n"):
        if not line:
            continue
        key, sep, value = line.partition(": ")
        require(key.lower() in allowed and key.lower() not in seen and sep and value.isprintable())
        seen.add(key.lower())


def inspect_archive(raw, seen, budget):
    # Only plain library JARs are admitted. Never extract untrusted ZIP paths.
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = set()
        has_classes = False
        for item in archive.infolist():
            name = item.filename
            budget[0] += 1
            budget[1] += item.file_size
            require(budget[0] <= 8192 and budget[1] <= 64 << 20)
            require(name == item.orig_filename and len(name) <= 240 and name not in names)
            require(not item.flag_bits & 1 and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
            require(not set(name.removesuffix("/").split("/")).intersection({"", ".", ".."}) and "\\" not in name)
            names.add(name)
            if item.is_dir():
                require(not item.file_size)
                continue
            require(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG))
            require(0 < item.file_size <= min(2 << 20, 128 * item.compress_size))
            data = archive.read(item)
            require(len(data) == item.file_size and not PRIVATE.search(data))
            if name == "META-INF/MANIFEST.MF":
                manifest_safe(data)
            elif CLASS.fullmatch(name):
                require(not name.startswith(("java/", "jdk/", "sun/")) and name not in seen)
                require(data.startswith(b"\xca\xfe\xba\xbe") and len(data) > 8)
                require(45 <= int.from_bytes(data[6:8], "big") <= 65 and data[4:6] != b"\xff\xff")
                seen.add(name)
                has_classes = True
            else:
                require(METADATA.fullmatch(name))
        require(has_classes)


def libraries(repo, lock, approved):
    rows = lock.splitlines()
    require(0 < len(rows) <= 32 and rows == sorted(rows))
    result, classes, budget = {}, set(), [0, 0]
    total = 0
    for n, row in enumerate(rows, 1):
        gav, pom, jar = row.split(" ")
        require(approved[gav] == [pom, jar])
        group, name, version = java_project.GAV.fullmatch(gav).groups()
        directory = repo.joinpath(*group.split("."), name, version)
        require(directory.resolve(strict=True) == directory)
        require(sha(read(directory / f"{name}-{version}.pom", 128 << 10)) == pom)
        raw = read(directory / f"{name}-{version}.jar", 4 << 20)
        total += len(raw)
        require(total <= 24 << 20 and sha(raw) == jar)
        inspect_archive(raw, classes, budget)
        result[f"lib/{n:03}.jar"] = raw
    return result, classes


def tool(work, module, args, *, inspect=False):
    # Keep JVM bootstrap and tool paths free of submitted classes and processors.
    with tempfile.TemporaryFile(dir=work) as output:
        cmd = [*JAVA, "-Dfile.encoding=UTF-8", "-cp", "empty", "-m", module, *args]
        run = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdout=output, env={"PATH": os.environ["PATH"], "LANG": "C", "HOME": str(work)},
                             timeout=25, check=False)
        require(run.returncode == 0 and output.tell() <= 256 << 10)
        if args == ["-version"]:
            output.seek(0)
            require(re.fullmatch(rb"javac 21(?:[.][0-9]+)*\s*", output.read()))
        if inspect:
            output.seek(0)
            require(MAIN.search(output.read()))


def compile_module(files, dependencies, external, level, entry):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for key in ("lib", "empty", "classes"):
            (root / key).mkdir()
        for key, raw in dependencies.items():
            write(root / key, raw)
        args = []
        for name, raw in sorted(files.items()):
            path = root / "src" / name
            path.parent.mkdir(exist_ok=True, parents=True)
            write(path, raw)
            args.append("src/" + name)
        compiler = "jdk.compiler/com.sun.tools.javac.Main"
        tool(root, compiler, ["-version"])
        # Some Java 21 images include javac but omit older platform signatures.
        # The current level is valid only with that exact compiler major.
        flags = ["-source", "21", "-target", "21"] if level == "21" else ["--release", level]
        tool(root, compiler,
             [*flags, "-proc:none", "-implicit:none", "-g:none", "-encoding", "UTF-8",
              "-processorpath", "empty", "-sourcepath", "empty", "-classpath", os.pathsep.join(dependencies),
              "-d", "classes", *args])
        classes = {}
        total = 0
        for file in sorted((root / "classes").rglob("*")):
            require(not file.is_symlink())
            if file.is_dir():
                continue
            name = file.relative_to(root / "classes").as_posix()
            require(len(name) <= 240 and CLASS.fullmatch(name) and name not in external and len(classes) < 1024)
            require(not name.startswith(("java/", "jdk/", "sun/")))
            raw = read(file, 1 << 20)
            total += len(raw)
            require(not PRIVATE.search(raw) and total < 4 << 20 and raw.startswith(b"\xca\xfe\xba\xbe"))
            classes[name] = raw
        require(classes and all(name.removesuffix(".java") + ".class" in classes for name in files))
        if entry:
            require(entry.replace(".", "/") + ".class" in classes)
            tool(root, "jdk.jdeps/com.sun.tools.javap.Main", ["-public", "-s", "-classpath", "classes", entry],
                 inspect=True)
        return classes


def application(classes, entry, paths):
    headers = ("Manifest-Version: 1.0", "Main-Class: " + entry, "Class-Path: " + " ".join(paths))
    data = "".join("\r\n ".join(line[i:i+68] for i in range(0, len(line), 68)) + "\r\n" for line in headers)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, raw in [("META-INF/MANIFEST.MF", (data + "\r\n").encode("ascii")), *sorted(classes.items())]:
            member = zipfile.ZipInfo(name)
            member.create_system = 3
            member.external_attr = 0o100444 << 16
            archive.writestr(member, raw)
    require(out.tell() <= 4 << 20)
    return out.getvalue()


def _assemble(sources, job, result, entry):
    """Call only in a disposable worker after authorizing source hashes and entry."""
    require(sys.flags.isolated and sys.dont_write_bytecode)
    pin = result["job_sha256"]
    private_worker(require)
    raw = read_job(pin)
    require(len(raw) <= 4 << 20 and job == json.loads(raw.decode("utf8"), object_pairs_hook=unique,
                                                    parse_constant=invalid_number))
    require(set(job) == {"files", "approved", "review"} and job["review"]["tool"] == "Maven")
    check_repository(job["approved"], sealed)
    base = Path.cwd()
    repo = base / "approved-project" / "repository"
    solved = java_project.resolve(raw, pin, base / "java-replay", base / "apache-maven-3.9.11", repo)
    require(fingerprints(job, pin, solved) == result)
    groups, selected = group_sources(sources, job["files"], solved["inventories"], entry)
    level = release(solved["candidate"])
    output = {}
    for module, files in sorted(groups.items()):
        dependencies, external = libraries(repo, solved["inventories"][module]["candidate"], job["approved"])
        classes = compile_module(files, dependencies, external, level, entry if module == selected else None)
        if module == selected:
            output["application.jar"] = application(classes, entry, dependencies)
            output.update(dependencies)
    check_repository(job["approved"], sealed)
    require(read_job(pin) == raw)
    expires = dt.datetime.fromisoformat(job["review"]["expires"].replace("Z", "+00:00"))
    require(expires > dt.datetime.now(dt.timezone.utc))
    require(sum(map(len, output.values())) <= 24 << 20)
    return output


def build(sources, job, result, entry):
    """Build a reviewed JAR without disclosing source, diagnostics or worker paths."""
    try:
        return _assemble(sources, job, result, entry)
    except Exception:
        raise ValueError("Application assembly held.") from None
