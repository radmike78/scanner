"""Exercise the CLI against a pinned, separately supplied NIST JSON schema."""
import hashlib
from functools import lru_cache
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

import jsonschema


# Draft 7 patterns use ECMAScript. Python re does not implement the Unicode
# property escapes in NIST's TokenDatatype. Pass data only through stdin.
@lru_cache(maxsize=512)
def ecma(pattern, value=None):
    source = """
    const [pattern, input] = JSON.parse(require('fs').readFileSync(0, 'utf8'))
    const compiled = new RegExp(pattern, 'u')
    if (input !== null && !compiled.test(input)) process.exitCode = 2
    """
    proc = subprocess.run(["node", "-e", source], input=json.dumps([pattern, value]),
                          text=True, timeout=5)
    if proc.returncode == 2:
        return False
    proc.check_returncode()
    return True


def pattern_check(validator, pattern, value, schema):
    if r"\p{" not in pattern:
        yield from jsonschema.Draft7Validator.VALIDATORS["pattern"](validator, pattern, value, schema)
    elif isinstance(value, str) and not ecma(pattern, value):
        yield jsonschema.ValidationError("invalid OSCAL token")


def validate(document, schema):
    formats = jsonschema.FormatChecker()
    formats.checks("regex")(ecma)
    validator = jsonschema.validators.extend(jsonschema.Draft7Validator, {"pattern": pattern_check})
    validator.check_schema(schema, format_checker=formats)
    validator(schema, format_checker=formats).validate(document)


def check(binary, schema):
    digest = "e404043fef9cc6108c0e895932f513043d54f28457b4eb02e74dc0cff1215e16"
    data = schema.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("expected NIST OSCAL 1.1.3 POA&M JSON schema")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        asset = "550e8400-e29b-41d4-a716-446655440001"
        item = "550e8400-e29b-41d4-a716-446655440002"
        subject = {"id": asset, "kind": "vm", "application": "example",
                   "expected": ["native"], "runs": []}
        state = {"schema": "krino.snapshot/v1", "captured_at": "2026-01-01T00:00:00Z",
                 "assets": [subject]}
        (root / "inventory").write_text(json.dumps(state))
        subject["posture"] = {"controls": [{"framework": "NIST SP 800-53", "id": "ac-2",
                                           "method": "missing"}]}
        snapshot = json.dumps(state).encode()
        (root / "snapshot").write_bytes(snapshot)
        plan = {"schema": "krino.poam/v1", "snapshot_sha256": hashlib.sha256(snapshot).hexdigest(),
                "system_id": "example", "asset": asset,
                "actions": [{"uuid": item, "control": "ac-2", "framework": "NIST SP 800-53",
                             "owner": "operations", "action": "Provide review records.",
                             "due": "2027-01-01T00:00:00Z"}]}
        (root / "plan").write_text(json.dumps(plan))
        args = [binary, "poam", "--snapshot", "snapshot", "--plan", "plan", "--output", "draft"]
        subprocess.run(args, cwd=root, check=True)
        draft = root / "draft"
        original = draft.read_bytes()
        if stat.S_IMODE(draft.stat().st_mode) != 0o600:
            raise ValueError("unsafe output permissions")
        if subprocess.run(args, cwd=root, stderr=subprocess.DEVNULL).returncode == 0 or draft.read_bytes() != original:
            raise ValueError("overwrote existing draft")
        validate(json.loads(original), json.loads(data))
        subprocess.run([binary, "attach-evidence", "--format", "poam", "--snapshot", "inventory",
                        "--asset", asset, "--input", "draft", "--output", "result"], cwd=root, check=True)
        claim, = json.loads((root / "result").read_bytes())["assets"][0]["posture"]["controls"]
        if claim["id"] != item or claim["result"] != "recorded" or claim["evidence_sha256"] != hashlib.sha256(original).hexdigest():
            raise ValueError("lost item identity or evidence")
        print("OSCAL 1.1.3 POA&M schema, private output, overwrite rejection and re-import passed")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]))
