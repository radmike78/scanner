"""Portable evaluation images. No volume, key, feed or customer data is exported."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

LIMIT = 512 << 20
SCHEMA = "krino.console-images/v1"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def check_id(image, revision, role=None):
    trial = role == "krino-eval-trial"
    key = "io.krino.trial" if trial else "io.krino.revision"
    require(image and (image.get("Labels") or {}).get(key) == revision,
            "Missing local image for this revision. Prepare it on the connected build host.")
    identifier = str(image.get("Id", "")).removeprefix("sha256:")
    require(re.fullmatch("[0-9a-f]{64}", identifier), "Invalid Podman image identity.")
    if trial:
        require(not image.get("Config", {}).get("Volumes") and
                image.get("Config", {}).get("Entrypoint") == ["/opt/krino/worker"],
                "Invalid isolated application worker.")
    return identifier


def transfer(source, destination, maximum):
    """Snapshot each regular file once. Never load directly from transfer media."""
    digest = hashlib.sha256()
    size = 0
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum,
                "Missing, empty or oversized offline artifact.")
        while chunk := stream.read(1 << 20):
            size += len(chunk)
            require(size <= info.st_size, "Offline artifact grew during verification.")
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
        require(size == info.st_size, "Incomplete offline artifact.")
    return {"sha256": digest.hexdigest(), "bytes": size}


def export(directory, images, revision, owned, pod):
    require(not directory.exists(), "Select a new private export directory.")
    records = {}
    for name, tag in images.items():
        records[name] = {"id": check_id(owned("image", tag), revision, name), "tag": tag}
        if name == "krino-eval-trial":
            require(records[name]["id"] == tag, "Trial worker differs from requested image ID.")
    directory.mkdir(mode=0o700)
    for name, item in records.items():
        path = directory / (name + ".tar")
        pod("save", "--format", "oci-archive", "--output", path, item["tag"], timeout=300)
        require(check_id(owned("image", item["tag"]), revision, name) == item["id"],
                "Image changed during export. Discard this incomplete export.")
        item.update(transfer(path, None, LIMIT))
    raw = json.dumps({"schema": SCHEMA, "revision": revision, "images": records},
                     sort_keys=True, separators=(",", ":")).encode()
    with (directory / "images.json").open("xb") as out:
        out.write(raw)
    print("Unsigned evaluation images. Approve and sign images.json separately.")
    print("Manifest SHA-256", hashlib.sha256(raw).hexdigest())


def signed_document(directory, private, prefix, manifest_pin, signer_pin):
    statement, signature = prefix + ".json", prefix + ".sig"
    for name, maximum in ((statement, 16384), ("signer.der", 44), (signature, 64)):
        with (private / name).open("xb") as destination:
            artifact = transfer(directory / name, destination, maximum)
        if name == statement:
            require(artifact["sha256"] == manifest_pin, "Offline manifest differs from approval.")
        if name == "signer.der":
            require(artifact["sha256"] == signer_pin and artifact["bytes"] == 44 and
                    (private / name).read_bytes().startswith(bytes.fromhex("302a300506032b6570032100")),
                    "Unapproved offline signing key.")
    verified = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                               "-inkey", private/"signer.der", "-rawin", "-in", private/statement,
                               "-sigfile", private/signature], capture_output=True, timeout=10)
    require(verified.returncode == 0, "Offline signature failed verification.")
    raw = (private / statement).read_bytes()
    return raw, json.loads(raw)


def stage(directory, private, images, revision, manifest_pin, signer_pin):
    raw, doc = signed_document(directory, private, "images", manifest_pin, signer_pin)
    require(isinstance(doc, dict) and set(doc) == {"schema", "revision", "images"}
            and json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() == raw
            and doc["schema"] == SCHEMA and doc["revision"] == revision
            and isinstance(doc["images"], dict) and set(doc["images"]) == set(images),
            "Offline manifest must match the checkout and selected services exactly.")
    records = doc["images"]
    for name, tag in images.items():
        item = records[name]
        require(isinstance(item, dict) and set(item) == {"id", "tag", "sha256", "bytes"}
                and item["tag"] == tag and (name != "krino-eval-trial" or item["id"] == tag)
                and type(item["bytes"]) is int and 0 < item["bytes"] <= LIMIT
                and all(isinstance(item[k], str) and re.fullmatch("[a-f0-9]{64}", item[k])
                        for k in ("sha256", "id")), "Invalid offline image record.")
    require(shutil.disk_usage(private).free >= sum(i["bytes"] for i in records.values()) + (64 << 20),
            "Free temporary space for the verified images and 64 MiB overhead.")
    for name, item in records.items():
        with (private / (name + ".tar")).open("xb") as out:
            actual = transfer(directory / (name + ".tar"), out, item["bytes"])
        require(all(actual[k] == item[k] for k in actual), "Offline archive differs from approval.")
    return records


def restore(directory, images, revision, manifest_pin, signer_pin, owned, pod):
    with tempfile.TemporaryDirectory() as tmp:
        private = Path(tmp)
        records = stage(directory, private, images, revision, manifest_pin, signer_pin)
        return load_staged(private, records, images, revision, owned, pod)


def load_staged(private, records, images, revision, owned, pod):
    """Only import snapshots returned by stage under the evaluation store lock."""
    missing = []
    for name, tag in images.items():
        current = owned("image", tag)
        if not current:
            missing.append(name)
        else:
            require(check_id(current, revision, name) == records[name]["id"],
                    "Existing image conflicts with approved media. Use a clean evaluation account.")
    for name in missing:
        pod("load", "--input", private/(name + ".tar"), timeout=300)
    for name, tag in images.items():
        require(check_id(owned("image", tag), revision, name) == records[name]["id"],
                "Loaded image identity mismatch. Do not start this evaluation.")
    print("Offline image identities verified. No image build or pull is permitted.")
    return {name: item["id"] for name, item in records.items()}
