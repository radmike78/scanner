#!/usr/bin/env python3
"""Check the benchmark's reader of vendor definitions against OpenSCAP.

oval.py decides which of a vendor's definitions hold for an image. This
runs OpenSCAP, the standard evaluator, on the same definitions and the
same image, and reports every definition the two disagree on.

    python3 bench/openscap_check.py IMAGE DEFINITIONS.xml WORKDIR

OpenSCAP 1.3 reads only the older of the two kinds of signature an rpm can
carry. Red Hat's newer packages carry only the newer kind, so OpenSCAP
answers "not signed by Red Hat" for packages that are. For the comparison
that one question is set aside in the copy OpenSCAP reads, after this has
checked, with the image's own rpm, that every package does carry the key
the definitions ask for. oval.py is given the definitions untouched.

It works for Red Hat's definitions. OpenSCAP stops with a fault on
Canonical's when it reads a copy of an image's files, which is why the
benchmark has a reader of its own.
"""

import os
import re
import subprocess
import sys

import oval


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    ref, xml, work = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])  # OpenSCAP needs the whole path
    defs = oval.Definitions(xml)
    image = oval.Image(ref, "rpm")
    try:
        mine = {k: v for k, (v, _) in oval.decide(defs, image).items()}
    finally:
        image.close()

    keys = oval.keys_asked_for(defs)
    carried = {i["signature_keyid"] for items in image.packages.values() for i in items if items[0]["name"] != "gpg-pubkey"}
    if len(keys) != 1 or carried != keys:
        sys.exit("the definitions ask for %s and the image's packages carry %s: the signature question cannot be set aside" % (sorted(keys), sorted(carried)))
    key = keys.pop()
    asks = re.compile(r'(signature_keyid operation=)"equals">%s<' % key)
    copy = os.path.join(work, "openscap-copy.xml")
    changed = 0
    with open(xml) as src, open(copy, "w") as out:
        for line in src:
            line, n = asks.subn(r'\1"pattern match">.*<', line)
            changed += n
            out.write(line)
    if changed != 1:
        sys.exit("expected one place that asks about the signature, found %d" % changed)

    root = os.path.join(work, "openscap-root")
    subprocess.run(["rm", "-rf", root], check=True)
    os.makedirs(root)
    container = subprocess.run(["podman", "create", ref], capture_output=True, check=True).stdout.decode().strip()
    try:
        export = subprocess.Popen(["podman", "export", container], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "--no-same-owner", "--no-same-permissions", "-C", root], stdin=export.stdout, stderr=subprocess.DEVNULL)
        export.wait()
        p = subprocess.run(["oscap", "oval", "eval", copy], env=dict(os.environ, OSCAP_PROBE_ROOT=root), capture_output=True, timeout=7200)
    finally:
        subprocess.run(["podman", "rm", "-f", container], capture_output=True)
        subprocess.run(["rm", "-rf", root, copy])
    out = p.stdout.decode()
    if "Evaluation done" not in out:
        sys.exit("OpenSCAP did not finish: %s" % p.stderr.decode(errors="replace")[-400:])
    theirs = dict(re.findall(r"^Definition (\S+): (\w[\w ]*)$", out, re.M))

    differ = sorted(k for k in set(mine) | set(theirs) if mine.get(k) != theirs.get(k))
    print("definitions: %d; hold: %d by this reader, %d by OpenSCAP; they differ on %d" % (
        len(mine), sum(v == oval.TRUE for v in mine.values()), sum(v == "true" for v in theirs.values()), len(differ)))
    for k in differ[:50]:
        print("  %s: this reader %s, OpenSCAP %s" % (k, mine.get(k), theirs.get(k)))
    sys.exit(1 if differ else 0)


if __name__ == "__main__":
    main()
