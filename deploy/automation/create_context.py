"""Prepare offline role assembly from an independently approved Debian EE."""
from importlib.metadata import version
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
FILES = ("guest/application.py", "guest/controller.py", "guest/guest.py", "project/guest.yml", "runner.py", "package_trial.py", "project/package.yml", "project/roles/package_trial/tasks/main.yml", "project/preflight.yml", "project/roles/preflight/tasks/main.yml")


def create(base, dest):
    if version("ansible-builder") != "3.2.0":
        raise ValueError("Use approved Ansible Builder 3.2.0")
    if not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[0-9a-f]{64}", base):
        raise ValueError("Expected approved registry/path@sha256:digest")
    dest = dest.resolve()
    if dest.exists():
        raise ValueError("Choose an unused output directory")
    spec = {"version": 3, "images": {"base_image": {"name": base}},
            "additional_build_files": [{"src": str(ROOT / name),
                                        "dest": str(Path("krino") / Path(name).parent)} for name in FILES]}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "execution-environment.yml"
        path.write_text(json.dumps(spec), encoding="utf-8")
        subprocess.run([sys.executable, "-IB", "-m", "ansible_builder", "create", "-f", str(path),
                        "--context", str(Path(tmp)/"context")], cwd=tmp, check=True)
        # Builder normally installs packages online in intermediate stages.
        # Copy only its exact reviewed inputs into a new offline overlay.
        files = {}
        for name in FILES:
            data = (Path(tmp) / "context/_build/krino" / name).read_bytes()
            if data != (ROOT / name).read_bytes():
                raise ValueError("Unexpected staged content")
            files[name] = data
        dest.mkdir(mode=0o700)
        for name, data in files.items():
            dst = dest / "krino" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        recipe = (ROOT / "Containerfile.in").read_text(encoding="utf-8")
        (dest / "Containerfile").write_text(recipe.replace("@BASE@", base), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: create_context.py BASE@sha256:DIGEST NEW_DIRECTORY")
    create(sys.argv[1], Path(sys.argv[2]))
