"""Create an unredistributed, disposable x86-64 CPython runtime for the CI image test."""
import hashlib
import io
import json
from pathlib import Path
import platform
import sys
import tarfile


def pack(members):
    stream = io.BytesIO()
    with tarfile.open(mode='w:', fileobj=stream, format=tarfile.USTAR_FORMAT) as writer:
        for name, data in sorted(members.items()):
            header = tarfile.TarInfo(name)
            header.mode = 0o555 if data.startswith(b'\x7fELF') else 0o444
            header.size = len(data)
            writer.addfile(header, io.BytesIO(data))
    return stream.getvalue()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def runtime():
    # Only a fixed set of OS packages, never an arbitrary submitted directory.
    if sys.executable != '/usr/bin/python3' or platform.machine() != "x86_64":
        raise ValueError("Requires /usr/bin/python3 on Linux x86-64")
    lib = "lib/x86_64-linux-gnu/"
    std = "lib/python%d.%d/" % sys.version_info[:2]
    contents = {"usr/local/bin/python3": Path("/usr/bin/python3").read_bytes()}
    for file in ["lib64/ld-linux-x86-64.so.2"] + [lib + name for name in
            ("libm.so.6", "libz.so.1", "libexpat.so.1", "libc.so.6")]:
        contents[file] = (Path("/") / file).read_bytes()
    for name in ("os.py", "encodings/__init__.py", "encodings/utf_8.py",
                 "encodings/aliases.py", "encodings/ascii.py", "codecs.py", "abc.py"):
        contents["usr/local/" + std + name] = (Path("/usr") / std / name).read_bytes()

    blobs = {"oci-layout": encode({"imageLayoutVersion": "1.0.0"})}
    prefix = "application/vnd.oci.image."

    def add(kind, data):
        digest = hashlib.sha256(data).hexdigest()
        blobs["blobs/sha256/" + digest] = data
        return dict(digest="sha256:" + digest, mediaType=prefix + kind, size=len(data))

    layer = add("layer.v1.tar", pack(contents))
    config = add("config.v1+json", encode(dict(architecture="amd64", os="linux",
        rootfs=dict(type="layers", diff_ids=[layer["digest"]]), config={})))
    manifest = add("manifest.v1+json", encode(dict(schemaVersion=2,
        mediaType=prefix + "manifest.v1+json", config=config, layers=[layer])))
    blobs["index.json"] = encode(dict(schemaVersion=2, mediaType=prefix + "index.v1+json",
                                     manifests=[manifest]))
    return pack(blobs), manifest["digest"]


if __name__ == "__main__":
    data, digest = runtime()
    with open("runtime.tar", "xb") as output:
        output.write(data)
    print(digest)
