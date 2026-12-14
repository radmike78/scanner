"""Compare two local Gosec reports without logging source or raw diagnostics."""
import hashlib
import json
from pathlib import Path
import sys


def require(ok):
    if not ok:
        raise ValueError("Gosec coverage or exact review mismatch. Inspect private reports and review changed sites.")


def verify(root, review, normal, raw):
    expected = review["sites"]
    for report in (normal, raw):
        require(report["Golang errors"] == {} and report["Stats"]["files"] >= 178)
        require(report["Stats"]["found"] == len(report["Issues"]))
    require(normal["Stats"]["files"] == raw["Stats"]["files"])
    require(normal["Stats"]["lines"] == raw["Stats"]["lines"])
    require(not normal["Issues"] and normal["Stats"]["nosec"] == len(expected))
    require(raw["Stats"]["nosec"] == 0 and len(raw["Issues"]) == len(expected))

    # Pin entire reviewed files and the callers that establish trust boundaries.
    for name, digest in review["sha256"].items():
        file = (root / name).resolve(strict=True)
        require(file.is_relative_to(root) and file.is_file())
        require(hashlib.sha256(file.read_bytes()).hexdigest() == digest)

    seen = set()
    for issue in raw["Issues"]:
        file = Path(issue["file"]).resolve(strict=True)
        name = file.relative_to(root).as_posix()
        key = f'{name}:{issue["line"]}:{issue["column"]}:{issue["rule_id"]}'
        require(name in review["sha256"] and key in expected and key not in seen)
        reason = expected[key]
        line = file.read_text().splitlines()[int(issue["line"].split("-")[0])-1]
        require(bool(reason) and line.endswith(f'#nosec {issue["rule_id"]} -- {reason}'))
        seen.add(key)
    require(seen == set(expected))


if __name__ == "__main__":
    try:
        data = [json.loads(Path(name).read_bytes()) for name in sys.argv[1:]]
        verify(Path.cwd().resolve(), *data)
    except (ValueError, TypeError, OSError, KeyError, IndexError):
        sys.exit("Gosec coverage or review mismatch. Reproduce locally. Release blocked.")
    print(f'Gosec checked {data[1]["Stats"]["files"]} files, {len(data[0]["sites"])} exact reviewed sites, zero unresolved alerts')
