"""Verify a Krino local assessment export against a separately recorded processor pin."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous report")
    return result


def verify(data, pin):
    if len(data) > 3 << 20:
        raise ValueError("Oversize export")
    envelope = json.loads(data, object_pairs_hook=unique)
    if set(envelope) != {"signature", "payload", "public_key"}:
        raise ValueError("Invalid envelope")
    key, payload, signature = [base64.b64decode(envelope[k], validate=True)
                               for k in ("public_key", "payload", "signature")]
    if (len(key) != 32 or len(signature) != 64 or len(payload) > 2 << 20
            or hashlib.sha256(key).hexdigest() != pin):
        raise ValueError("Unrecognized key or malformed export")
    with tempfile.TemporaryDirectory() as root:
        p = Path(root)
        # RFC 8410 SubjectPublicKeyInfo for a raw Ed25519 public key.
        (p / "key.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + key)
        (p / "signature").write_bytes(signature)
        (p / "payload").write_bytes(payload)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                        "-inkey", "key.der", "-rawin", "-in", "payload", "-sigfile", "signature"],
                       cwd=p, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    report = json.loads(payload, object_pairs_hook=unique)
    if report["schema"] != "krino.local-briefing/v1" or not 1 <= len(report["jobs"]) <= 48:
        raise ValueError("Unexpected report")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("key_sha256", help="SHA-256 of the trusted 32-byte processor public key")
    args = parser.parse_args()
    try:
        with args.file.open("rb") as source:
            result = verify(source.read((3 << 20) + 1), args.key_sha256)
        print(json.dumps(result, indent=2))
    except (OSError, TypeError, KeyError, ValueError, RecursionError, subprocess.SubprocessError):
        parser.exit(1, "Could not verify this export. Check the file, processor key and OpenSSL 3.\n")
