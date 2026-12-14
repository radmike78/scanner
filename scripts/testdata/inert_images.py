"""Two fixed scratch images. No registry, arbitrary inputs or executable files."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from platform_image import encode, make_image


def build():
    for version in ("1.2.5", "1.2.6"):
        modules = {"minimist": version, "krino-inert-marker": "0.0.1"}
        packages = {"node_modules/" + k: {"name": k, "version": v} for k, v in modules.items()}
        files = {"app/package-lock.json": encode({"lockfileVersion": 3, "packages": packages})}
        files.update({"app/" + k + "/package.json": encode(v) for k, v in packages.items()})
        archive, manifest, config = make_image(files, "0" * 40)
        with Path(version + ".tar").open("xb") as f:
            f.write(archive)
        print(version, manifest, config)


if __name__ == "__main__":
    build()
