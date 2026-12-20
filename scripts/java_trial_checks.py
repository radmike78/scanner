"""Negative controls for an existing fixed Java trial. Never execute receipt bytes."""
from pathlib import Path
import copy
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from java_trial import require, validate, verify


def rejected(check, *args):
    try:
        check(*args)
    except (ValueError, OSError, subprocess.CalledProcessError):
        return
    raise ValueError("invalid Java evidence accepted")


def checks(root, pin):
    original = verify(root, pin)
    rejected(verify, root, "0"*64)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / 'private'
        shutil.copytree(root, folder)
        for path in folder.iterdir():
            data = path.read_bytes()
            path.chmod(0o600)
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            rejected(verify, folder, pin)
            path.write_bytes(data)
        require(verify(folder, pin) == original)
        (folder / 'unlisted').touch()
        rejected(verify, folder, pin)
        (folder / 'unlisted').unlink()
        (folder / 'candidate.jar').unlink()
        (folder / 'candidate.jar').symlink_to(root / 'candidate.jar')
        rejected(verify, folder, pin)
    # Simulate recorder mistakes after parsing. No signing keys are needed.
    for key, val in [('release', True), ('security', 'closed'), ('quarantined', [])]:
        rejected(validate, {**original['report'], key: val}, root)
    for phase, key, value in [('original', 'lib', '1.3.0'), ('candidate', 'transactions', 0),
                              ('restart', 'passed', False), ('negative', 'passed', True),
                              ('recovery', 'jar_sha256', '0'*64)]:
        changed = copy.deepcopy(original['report'])
        changed['phases'][phase][key] = value
        rejected(validate, changed, root)
    require(verify(root, pin) == original)
    print('17 Java receipt, file and outcome substitutions rejected. Original verification passed.')


if __name__ == '__main__':
    os.umask(0o077)
    checks(Path(sys.argv[1]), sys.argv[2])
