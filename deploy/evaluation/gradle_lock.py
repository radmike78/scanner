"""Generate two native locks from approved, closed Maven graphs in disposable Podman."""
import argparse
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib

import project_media
from scanner_media import FLAGS, MIB, PIN, check, instant, opened, secure_dir

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import gradle_import as importer
from java_build import inspect_archive
sys.path.pop(0)


# No projects, repository files or executable instructions are interpolated.
# The only variable inputs read by Gradle are normalized GAV rows and the
# corresponding Maven artifacts. No plugins from the supplied repository.
SETTINGS = b"rootProject.name='review'\ninclude 'before', 'after'\n"
BUILD = b"""
if (gradle.gradleVersion != '8.14.3' || JavaVersion.current().majorVersion != '21') {
    throw new GradleException('Unsupported resolver toolchain')
}
subprojects {
    configurations {
        implementation { canBeResolved = false; canBeConsumed = false }
        compileClasspath {
            canBeConsumed = false
            extendsFrom implementation
            attributes.attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage, Usage.JAVA_API))
        }
        runtimeClasspath {
            canBeConsumed = false
            extendsFrom implementation
            attributes.attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage, Usage.JAVA_RUNTIME))
        }
    }
    repositories {
        maven {
            url = rootProject.file('repository').toURI()
            metadataSources { mavenPom(); ignoreGradleMetadataRedirection() }
        }
    }
    file('roots.txt').readLines('US-ASCII').each { coordinate ->
        dependencies.add('implementation', coordinate)
    }
    [configurations.compileClasspath, configurations.runtimeClasspath].each { config ->
        config.resolutionStrategy.activateDependencyLocking()
        config.resolutionStrategy.failOnVersionConflict()
    }
    tasks.register('reviewLocks') {
        doLast {
            configurations.compileClasspath.resolve()
            configurations.runtimeClasspath.resolve()
        }
    }
}
"""
GRADLE = ["--offline", "--no-daemon", "--no-watch-fs", "--no-build-cache", "--no-configuration-cache",
          "--max-workers=1", "--console=plain", "--quiet", "-Dorg.gradle.native=false",
          "-Dorg.gradle.jvmargs=-Xmx192m", "-Dorg.gradle.java.installations.auto-download=false",
          "--write-locks", "reviewLocks"]
SEPARATOR = b"---KRINO-LOCK---\n"


def transfer(fd, request, graphs, roots):
    """Construct a fresh tar stream. Never bind-mount the operator directory."""
    output = io.BytesIO()
    total = 0
    copied = set()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        def send(name, data):
            item = tarfile.TarInfo(name)
            item.mode, item.size = 0o400, len(data)
            archive.addfile(item, io.BytesIO(data))

        send("settings.gradle", SETTINGS)
        send("build.gradle", BUILD)
        for phase, graph in zip(("before", "after"), graphs, strict=True):
            rows = "".join(f"{name}:{graph[name]}\n" for name in sorted(roots))
            send(phase + "/roots.txt", rows.encode("ascii"))
            dependencies, classes, budget, size = {}, set(), [0, 0], 0
            for name, version in sorted(graph.items()):
                group, artifact = name.split(":")
                parts = group.split(".")
                check(len(parts) <= 24 and all(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_-]*", p)
                                               for p in [*parts, artifact]))
                gav = f"{name}:{version}"
                stem = f"repository/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}"
                hashes = request["approved"][gav]
                check(isinstance(hashes, list) and len(hashes) == 2 and len(gav) <= 240)
                for suffix, limit, digest in ((".pom", 128 << 10, hashes[0]), (".jar", 4*MIB, hashes[1])):
                    path = stem + suffix
                    with opened(fd, path, limit) as handle:
                        data = handle.read(limit + 1)
                    check(len(data) <= limit and hashlib.sha256(data).hexdigest() == digest,
                          "An approved dependency is missing or changed.")
                    if suffix == ".pom":
                        dependencies[name] = importer.edges(data, gav, graph)
                    else:
                        size += len(data)
                        check(size <= 24*MIB)
                        inspect_archive(data, classes, budget)
                    if path not in copied:
                        total += len(data)
                        check(total <= 48*MIB)
                        copied.add(path)
                        send(path, data)
            importer.closed_graph(roots, dependencies)
    return output


def podman_command(image):
    check(re.fullmatch("sha256:[a-f0-9]{64}", image), "Use the approved local image ID, including sha256:.")
    script = """umask 077
tar -xf -
/opt/gradle/bin/gradle "$@" >/dev/null
cat before/gradle.lockfile
echo '---KRINO-LOCK---'
cat after/gradle.lockfile
"""
    return ["podman", "--remote=false", "run", "-i", "--rm", "--pull=never", "--network=none",
            "--read-only", "--read-only-tmpfs=false", "--no-healthcheck", "--image-volume=ignore", "--http-proxy=false",
            "--user=65532:65532", "--cap-drop=all", "--security-opt=no-new-privileges",
            "--memory=1g", "--memory-swap=1g", "--cpus=2", "--pids-limit=96", "--ulimit=nofile=512:512",
            "--timeout=120", "--log-driver=none", "--tmpfs=/work:rw,noexec,nodev,nosuid,size=384m,uid=65532,gid=65532,mode=0700",
            "--tmpfs=/tmp:rw,noexec,nodev,nosuid,size=16m,uid=65532,gid=65532,mode=0700",
            "--workdir=/work", "--entrypoint=/usr/bin/env", image, "-i", "PATH=/usr/bin:/bin", "HOME=/work",
            "GRADLE_USER_HOME=/work/home", "JAVA_OPTS=-Duser.home=/work -Djava.io.tmpdir=/work",
            "/bin/sh", "-eu", "-c", script, "review", *GRADLE]


def generate(fd, pin, image):
    secure_dir(fd)
    check(PIN.fullmatch(pin))
    _, request = project_media.document(fd, "gradle-request.json", pin, 4*MIB)
    check(set(request) == {"files", "review", "approved"} and request["review"]["gradle_import"] is True)
    expires = instant(request["review"]["expires"])
    original, candidate, roots, _ = importer.reviewed_graphs(request)
    graphs = original, candidate
    payload = transfer(fd, request, graphs, roots)
    with tempfile.TemporaryFile() as stream, tempfile.TemporaryFile() as output:
        stream.write(payload.getbuffer())
        stream.seek(0)
        subprocess.run(podman_command(image), check=True, stdin=stream, stdout=output, timeout=145,
                       stderr=subprocess.DEVNULL)
        check(0 < output.tell() <= 200 << 10)
        output.seek(0)
        before, after = output.read(200 << 10).split(SEPARATOR)
    check(importer.graph(before) == original and importer.graph(after) == candidate,
          "Native resolution differs from the reviewed versions.")
    check(dt.datetime.now(dt.timezone.utc) < expires, "The review expired.")
    return after


def main(argv, prerequisites, pod):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-dir", required=True)
    parser.add_argument("--request-pin", required=True)
    parser.add_argument("--approved-image", required=True, help="exact preloaded image ID sha256:…")
    args = parser.parse_args(argv)
    prerequisites()
    try:
        podman_command(args.approved_image)
        local = pod("--remote=false", "image", "inspect", "--format", "{{.Id}}", args.approved_image)
        check("sha256:" + local.removeprefix("sha256:") == args.approved_image)
        fd = os.open(args.from_dir, FLAGS | os.O_DIRECTORY)
        try:
            lock = generate(fd, args.request_pin, args.approved_image)
            with os.fdopen(os.open("gradle.lockfile", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                   0o600, dir_fd=fd), "wb") as out:
                out.write(lock)
        finally:
            os.close(fd)
    except (RuntimeError, KeyError, IndexError, AttributeError, OSError, ValueError, TypeError, RecursionError,
            subprocess.SubprocessError, ET.ParseError, zipfile.BadZipFile, zlib.error, tarfile.TarError):
        raise RuntimeError("Gradle preparation held. Check the approved image, private inputs, pins, graph, expiry "
                           "and available memory. Use a fresh directory without an existing gradle.lockfile.") from None
    print(json.dumps({"image_id":args.approved_image, "request_sha256":args.request_pin,
                      "gradle":"8.14.3", "lock_sha256":hashlib.sha256(lock).hexdigest()}, sort_keys=True))
