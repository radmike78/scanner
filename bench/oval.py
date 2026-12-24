"""Read a vendor's OVAL definitions and decide which hold for an image.

OVAL is the form Red Hat, Canonical, SUSE, Oracle and AlmaLinux publish
their security answers in: for each advisory or CVE, a small tree of tests
such as "package openssl is installed and older than 3.0.7-28".

The standard evaluator, OpenSCAP, could not be used for every vendor: on a
copy of an image's files it crashes on Canonical's definitions, and does
not read the kind of signature Red Hat's newer packages carry. So this
evaluates the same trees itself, in the plainest way that is right:

  * what is installed, and who signed it, is asked of the image's own
    package manager;
  * whether one version is older than another is asked of the image's own
    `rpm` or `dpkg`;
  * a test of a kind this does not know is neither true nor false, and a
    definition that depends on one is left out and counted.

Where OpenSCAP does work, the benchmark's tests compare the two.
"""

import io
import re
import subprocess
import tarfile
import xml.etree.ElementTree as ET

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
TRUE, FALSE, UNKNOWN = "true", "false", "unknown"


def local(tag):
    return tag.rsplit("}", 1)[-1]


class Definitions:
    """A vendor's file, kept as plain tables."""

    def __init__(self, path):
        self.definitions = {}  # id -> (class, cves, criteria tree)
        self.tests = {}        # id -> (kind, check, existence, object id, [state ids], state operator)
        self.objects = {}      # id -> {entity: (operation, value or [values], var_ref)}
        self.states = {}       # id -> [(entity, operation, datatype, value)]
        self.variables = {}    # id -> [values]
        depth, section = 0, None
        for event, el in ET.iterparse(path, events=("start", "end")):
            if event == "start":
                depth += 1
                if depth == 2:
                    section = local(el.tag)
                continue
            depth -= 1
            if depth != 2:
                continue
            ident = el.get("id")
            if section == "definitions":
                self.definitions[ident] = (el.get("class"), self._cves(el), self._criteria(self._child(el, "criteria")))
            elif section == "tests":
                obj, states = None, []
                for child in el:
                    if local(child.tag) == "object":
                        obj = child.get("object_ref")
                    elif local(child.tag) == "state":
                        states.append(child.get("state_ref"))
                self.tests[ident] = (local(el.tag), el.get("check", "all"), el.get("check_existence", "at_least_one_exists"), obj, states, el.get("state_operator", "AND"))
            elif section == "objects":
                self.objects[ident] = (local(el.tag), {local(c.tag): (c.get("operation", "equals"), (c.text or "").strip(), c.get("var_ref")) for c in el})
            elif section == "states":
                self.states[ident] = [(local(c.tag), c.get("operation", "equals"), c.get("datatype", "string"), (c.text or "").strip()) for c in el]
            elif section == "variables":
                self.variables[ident] = [(v.text or "").strip() for v in el if local(v.tag) == "value"]
            el.clear()

    @staticmethod
    def _child(el, name):
        for c in el:
            if local(c.tag) == name:
                return c
        return None

    @staticmethod
    def _cves(el):
        found = set()
        for node in el.iter():
            tag = local(node.tag)
            if tag == "reference":
                found.update(CVE.findall(node.get("ref_id") or ""))
            elif tag in ("cve", "title"):
                found.update(CVE.findall(node.text or ""))
        return found

    def _criteria(self, el):
        if el is None:
            return None
        tag = local(el.tag)
        negate = el.get("negate", "false") == "true"
        if tag == "criterion":
            return ("test", el.get("test_ref"), negate)
        if tag == "extend_definition":
            return ("definition", el.get("definition_ref"), negate)
        return (el.get("operator", "AND"), [self._criteria(c) for c in el if local(c.tag) in ("criteria", "criterion", "extend_definition")], negate)


class Image:
    """What an image has installed, as its own package manager tells it."""

    RPM = r"%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{RSAHEADER:pgpsig}|%{DSAHEADER:pgpsig}|%{SIGPGP:pgpsig}|%{SIGGPG:pgpsig}\n"

    def __init__(self, ref, kind):
        self.ref, self.kind = ref, kind
        self.packages = {}  # name -> [item]
        self._owners = {}   # file path -> [item]
        self._files = {}    # file path -> text, or None when it is not there
        self._container = None
        if kind == "rpm":
            for line in self._run(["rpm", "-qa", "--qf", self.RPM]).splitlines():
                item = self._rpm(line)
                if item:
                    self.packages.setdefault(item["name"], []).append(item)
        else:
            out = self._run(["dpkg-query", "-W", "-f", r"${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n"])
            for line in out.splitlines():
                name, version, arch, status = (line.split("\t") + [""] * 4)[:4]
                if status == "installed":
                    self.packages.setdefault(name, []).append({"name": name, "evr": version, "arch": arch, "version": version})

    @staticmethod
    def _rpm(line):
        parts = line.split("\t")
        if len(parts) != 6:
            return None
        name, epoch, version, release, arch, sig = parts
        key = re.search(r"Key ID ([0-9a-f]{16})", sig)
        return {"name": name, "epoch": epoch, "version": version, "release": release, "arch": arch,
                "evr": "%s:%s-%s" % (epoch, version, release), "signature_keyid": key.group(1) if key else ""}

    def _run(self, cmd, stdin=None):
        p = subprocess.run(["podman", "run", "--rm", "-i", "--network", "none", "--entrypoint", cmd[0], self.ref] + cmd[1:],
                           input=stdin, capture_output=True, timeout=900)
        if p.returncode != 0:
            raise RuntimeError("%s in the image failed: %s" % (cmd[0], p.stderr.decode(errors="replace")[-300:]))
        return p.stdout.decode(errors="replace")

    def close(self):
        if self._container:
            subprocess.run(["podman", "rm", "-f", self._container], capture_output=True)
            self._container = None

    def unsigned(self):
        """Names of rpm packages that carry no signature this could read."""
        return sorted(n for n, items in self.packages.items() if n != "gpg-pubkey" and any(not i.get("signature_keyid") for i in items))

    def owner(self, path):
        """The packages that own a file, for tests that ask which release this is."""
        if path not in self._owners:
            p = subprocess.run(["podman", "run", "--rm", "--network", "none", "--entrypoint", "rpm", self.ref, "-qf", path, "--qf", self.RPM],
                               capture_output=True, timeout=300)
            rows = []
            if p.returncode == 0:
                rows = [dict(item, filepath=path) for item in map(self._rpm, p.stdout.decode(errors="replace").splitlines()) if item]
            self._owners[path] = rows
        return self._owners[path]

    def file(self, path):
        """A text file from the image, read without running anything in it."""
        if path not in self._files:
            if self._container is None:
                p = subprocess.run(["podman", "create", "--network", "none", self.ref], capture_output=True, timeout=300)
                if p.returncode != 0:
                    raise RuntimeError("could not prepare the image: %s" % p.stderr.decode(errors="replace")[-300:])
                self._container = p.stdout.decode().strip()
            text = None
            p = subprocess.run(["podman", "cp", "%s:%s" % (self._container, path), "-"], capture_output=True, timeout=300)
            if p.returncode == 0:
                try:
                    with tarfile.open(fileobj=io.BytesIO(p.stdout)) as tar:
                        members = [m for m in tar.getmembers() if m.isfile()]
                        if len(members) == 1 and members[0].size <= 4 << 20:
                            text = tar.extractfile(members[0]).read().decode(errors="replace")
                except tarfile.TarError:
                    text = None
            self._files[path] = text
        return self._files[path]

    def older(self, pairs):
        """For each (a, b): -1, 0 or 1 as a is older than, the same as or newer than b."""
        pairs = sorted(set(pairs))
        if not pairs:
            return {}
        for a, b in pairs:
            for v in (a, b):
                if not re.fullmatch(r"[A-Za-z0-9.+:~_^-]+", v):
                    raise RuntimeError("a version that is not safe to pass on: %r" % v)
        if self.kind == "rpm":
            # rpm compares a version and a release each as one string. The
            # epoch is a number in front, compared as a number. What rpm's
            # print writes runs together, so each answer ends in a space.
            script = ('%{lua:for l in io.lines() do local a,b=l:match("(%S+) (%S+)") '
                      'local function p(s) local e,r=s:match("^(%d+):(.*)$") if not e then e,r="0",s end '
                      'local v,rel=r:match("^(.*)-([^-]*)$") if not v then v,rel=r,"" end return tonumber(e),v,rel end '
                      'local ea,va,ra=p(a) local eb,vb,rb=p(b) local c=0 '
                      'if ea<eb then c=-1 elseif ea>eb then c=1 else c=rpm.vercmp(va,vb) if c==0 then c=rpm.vercmp(ra,rb) end end print(c.." ") end}')
            answers = self._run(["rpm", "--eval", script], stdin="".join("%s %s\n" % p for p in pairs).encode()).split()
        else:
            lines = ["if dpkg --compare-versions '%s' lt '%s'; then echo -1; elif dpkg --compare-versions '%s' eq '%s'; then echo 0; else echo 1; fi" % (a, b, a, b) for a, b in pairs]
            answers = self._run(["sh"], stdin="\n".join(lines).encode()).split()
        if len(answers) != len(pairs):
            raise RuntimeError("the image's own tool answered %d of %d comparisons" % (len(answers), len(pairs)))
        return {pair: int(answer) for pair, answer in zip(pairs, answers)}


PACKAGE_TESTS = ("rpminfo_test", "dpkginfo_test")
ORDER = {"less than": lambda c: c < 0, "less than or equal": lambda c: c <= 0, "equals": lambda c: c == 0,
         "not equal": lambda c: c != 0, "greater than": lambda c: c > 0, "greater than or equal": lambda c: c >= 0}


def _items(defs, image, test):
    """The things a test looks at, or None when this cannot tell."""
    kind, obj_id = test[0], test[3]
    _, obj = defs.objects.get(obj_id, (None, {}))
    if kind in PACKAGE_TESTS:
        op, value, var = obj.get("name", ("equals", "", None))
        if var:
            if var not in defs.variables:
                return None
            names = defs.variables[var]
        elif op == "pattern match":
            pattern = re.compile(value)
            names = [n for n in image.packages if pattern.search(n)]
        elif op == "equals":
            names = [value]
        else:
            return None
        return [item for n in names for item in image.packages.get(n, [])]
    if kind == "rpmverifyfile_test":
        op, path, var = obj.get("filepath", ("equals", "", None))
        if op != "equals" or var or not path:
            return None
        return image.owner(path)
    if kind == "textfilecontent54_test":
        op, path, var = obj.get("filepath", ("equals", "", None))
        pattern = obj.get("pattern", ("pattern match", "", None))
        iop, instance, _ = obj.get("instance", ("equals", "1", None))
        if op != "equals" or var or not path or pattern[2] or not instance.isdigit() or iop not in ("equals", "greater than or equal"):
            return None
        text = image.file(path)
        if text is None:
            return []
        try:
            # OVAL reads a file with ^ and $ matching at each line.
            found = list(re.finditer(pattern[1], text, re.M))
        except re.error:
            return None
        n = int(instance)
        chosen = found[n - 1:n] if iop == "equals" else found[n - 1:]
        return [{"filepath": path, "text": m.group(0), "subexpression": m.group(1) if m.groups() else None} for m in chosen]
    return None


def _wanted_comparisons(defs, image):
    """Every version comparison the definitions will ask for, gathered so
    the image's tool is started once."""
    pairs = []
    for test in defs.tests.values():
        if test[0] not in PACKAGE_TESTS:
            continue
        items = _items(defs, image, test)
        if not items:
            continue
        for sid in test[4]:
            for entity, op, _, value in defs.states.get(sid, []):
                if entity == "evr" and op in ORDER and value:
                    pairs.extend((item["evr"], _evr(value, image.kind)) for item in items)
    return image.older(pairs)


def _evr(value, kind):
    # Vendors write an epoch of 0 where there is none, and so does this.
    if kind == "rpm" and not re.match(r"\d+:", value):
        return "0:" + value
    return value


def _holds(entity, op, value, item, cmp, kind):
    have = item.get(entity)
    if have is None:
        return UNKNOWN
    if op == "pattern match":
        try:
            return TRUE if re.search(value, have) else FALSE
        except re.error:
            return UNKNOWN
    if entity == "evr":
        c = cmp.get((have, _evr(value, kind)))
        if c is None or op not in ORDER:
            return UNKNOWN
        return TRUE if ORDER[op](c) else FALSE
    if op == "equals":
        return TRUE if have == value else FALSE
    if op == "not equal":
        return TRUE if have != value else FALSE
    return UNKNOWN


def _checked(check, answers):
    """Put the answers for each item together the way the test asks."""
    if check == "at least one":
        return _any(answers)
    if check == "all":
        return _all(answers)
    if check == "none satisfy":
        return _not(_any(answers))
    return UNKNOWN


def _test(defs, image, tid, cmp, cache):
    if tid in cache:
        return cache[tid]
    test = defs.tests.get(tid)
    result = UNKNOWN
    if test and test[0] == "family_test":
        # Every image this is used on is a Linux image.
        result = TRUE
    elif test:
        _, check, existence, _, states, state_op = test
        items = _items(defs, image, test)
        if items is None or existence not in ("at_least_one_exists", "none_exist", "any_exist"):
            result = UNKNOWN
        elif existence == "none_exist":
            result = TRUE if not items else FALSE
        elif not items:
            result = TRUE if existence == "any_exist" else FALSE
        elif not states:
            result = TRUE
        else:
            per_item = []
            for item in items:
                answers = [_all([_holds(e, op, v, item, cmp, image.kind) for e, op, _, v in defs.states.get(sid, [(None, None, None, None)])]) for sid in states]
                per_item.append(_all(answers) if state_op == "AND" else _any(answers) if state_op == "OR" else UNKNOWN)
            result = _checked(check, per_item)
    cache[tid] = result
    return result


def _all(values):
    if FALSE in values:
        return FALSE
    return UNKNOWN if UNKNOWN in values else TRUE


def _any(values):
    if TRUE in values:
        return TRUE
    return UNKNOWN if UNKNOWN in values else FALSE


def _not(value):
    return {TRUE: FALSE, FALSE: TRUE}.get(value, UNKNOWN)


def _tree(defs, image, node, cmp, cache, done, seen):
    if node is None:
        return UNKNOWN
    kind, body, negate = node
    if kind == "test":
        result = _test(defs, image, body, cmp, cache)
    elif kind == "definition":
        if body in done:
            result = done[body]
        elif body in seen or body not in defs.definitions:
            result = UNKNOWN
        else:
            result = done[body] = _tree(defs, image, defs.definitions[body][2], cmp, cache, done, seen | {body})
    else:
        parts = [_tree(defs, image, child, cmp, cache, done, seen) for child in body]
        result = _all(parts) if kind == "AND" else _any(parts) if kind == "OR" else UNKNOWN
    return _not(result) if negate else result


def keys_asked_for(defs):
    """The signing keys a file's definitions ask packages to carry."""
    return {v for states in defs.states.values() for e, op, _, v in states if e == "signature_keyid" and op == "equals"}


def complete(defs):
    """Whether a file speaks for whole CVEs, fixed or not.

    Red Hat, Canonical and SUSE publish a definition for each CVE. Oracle
    and AlmaLinux publish their fixes only: such a file says what a fix
    covers, and nothing about a package the fix does not name."""
    return any(cls == "vulnerability" for cls, _, _ in defs.definitions.values())


def named(defs):
    """For each CVE, the package names its definitions test."""
    out = {}

    def walk(node, into, seen):
        if node is None:
            return
        kind, body, _ = node
        if kind == "test":
            test = defs.tests.get(body)
            if test and test[0] in PACKAGE_TESTS:
                _, obj = defs.objects.get(test[3], (None, {}))
                op, value, var = obj.get("name", ("equals", "", None))
                into.update(defs.variables.get(var, []) if var else [value] if op == "equals" else [])
        elif kind == "definition":
            if body not in seen and body in defs.definitions:
                walk(defs.definitions[body][2], into, seen | {body})
        else:
            for child in body:
                walk(child, into, seen)

    for ident, (_, cves, tree) in defs.definitions.items():
        names = set()
        walk(tree, names, {ident})
        for cve in cves:
            out.setdefault(cve, set()).update(names)
    return out


def decide(defs, image):
    """Return {definition id: (verdict, cves)}."""
    cmp = _wanted_comparisons(defs, image)
    cache, done, out = {}, {}, {}
    for ident, (_, cves, tree) in defs.definitions.items():
        if ident not in done:
            done[ident] = _tree(defs, image, tree, cmp, cache, done, {ident})
        out[ident] = (done[ident], cves)
    return out


def evaluate(path, ref, kind):
    """Return ({definition id: (verdict, cves)}, the image) for an image."""
    defs = Definitions(path)
    image = Image(ref, kind)
    try:
        return decide(defs, image), image
    finally:
        image.close()
