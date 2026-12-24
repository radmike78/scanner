"""The benchmark's reader of vendor definitions, on small made-up files.

No image is run: a stand-in says what is installed and which version is
older. What the reader makes of real vendor files is checked against
OpenSCAP by bench/openscap_check.py."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench"))

import oval  # noqa: E402

HEAD = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns:red-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
  xmlns:ind-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
  xmlns:unix-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix">
<generator/>
"""


def definition(ident, cve, criteria, cls="patch"):
    return """<definition id="%s" class="%s" version="1"><metadata><title>t</title>
      <reference source="CVE" ref_id="%s"/></metadata>%s</definition>""" % (ident, cls, cve, criteria)


RPM = HEAD + "<definitions>" + definition("d:curl", "CVE-2026-0001", """
  <criteria operator="OR">
    <criterion test_ref="t:not-this-vendor"/>
    <criteria operator="AND">
      <criterion test_ref="t:release9"/>
      <criteria operator="OR">
        <criteria operator="AND"><criterion test_ref="t:curl-old"/><criterion test_ref="t:curl-signed"/></criteria>
        <criteria operator="AND"><criterion test_ref="t:wget-old"/><criterion test_ref="t:wget-signed"/></criteria>
      </criteria>
    </criteria>
  </criteria>""") + definition("d:module", "CVE-2026-0002", """
  <criteria operator="AND">
    <criterion test_ref="t:module"/><criterion test_ref="t:curl-old"/>
  </criteria>""") + definition("d:kernel", "CVE-2026-0003", """
  <criteria operator="AND"><criterion test_ref="t:running"/><criterion test_ref="t:curl-old"/></criteria>
  """, "vulnerability") + definition("d:kernel-or", "CVE-2026-0004", """
  <criteria operator="OR"><criterion test_ref="t:running"/><criterion test_ref="t:curl-old"/></criteria>
  """, "vulnerability") + definition("d:absent", "CVE-2026-0005", """
  <criteria operator="AND"><criterion test_ref="t:no-telnet"/><criterion test_ref="t:curl-old" negate="true"/></criteria>
  """) + definition("d:extends", "CVE-2026-0006", """
  <criteria operator="AND"><extend_definition definition_ref="d:curl"/><criterion test_ref="t:curl-there"/></criteria>
  """) + definition("d:none", "CVE-2026-0007", "") + """</definitions>
<tests>
  <red-def:rpmverifyfile_test id="t:not-this-vendor" check="none satisfy" version="1">
    <red-def:object object_ref="o:release"/><red-def:state state_ref="s:release-name"/></red-def:rpmverifyfile_test>
  <red-def:rpmverifyfile_test id="t:release9" check="at least one" version="1">
    <red-def:object object_ref="o:release"/><red-def:state state_ref="s:release9"/></red-def:rpmverifyfile_test>
  <red-def:rpminfo_test id="t:curl-old" check="at least one" version="1">
    <red-def:object object_ref="o:curl"/><red-def:state state_ref="s:curl-old"/></red-def:rpminfo_test>
  <red-def:rpminfo_test id="t:curl-signed" check="at least one" version="1">
    <red-def:object object_ref="o:curl"/><red-def:state state_ref="s:signed"/></red-def:rpminfo_test>
  <red-def:rpminfo_test id="t:wget-old" check="at least one" version="1">
    <red-def:object object_ref="o:wget"/><red-def:state state_ref="s:curl-old"/></red-def:rpminfo_test>
  <red-def:rpminfo_test id="t:wget-signed" check="at least one" version="1">
    <red-def:object object_ref="o:wget"/><red-def:state state_ref="s:signed"/></red-def:rpminfo_test>
  <red-def:rpminfo_test id="t:curl-there" check="at least one" check_existence="at_least_one_exists" version="1">
    <red-def:object object_ref="o:curl"/></red-def:rpminfo_test>
  <red-def:rpminfo_test id="t:no-telnet" check="at least one" check_existence="none_exist" version="1">
    <red-def:object object_ref="o:telnet"/></red-def:rpminfo_test>
  <ind-def:textfilecontent54_test id="t:module" check="all" version="1">
    <ind-def:object object_ref="o:module"/><ind-def:state state_ref="s:module"/></ind-def:textfilecontent54_test>
  <unix-def:uname_test id="t:running" check="at least one" version="1">
    <unix-def:object object_ref="o:uname"/><unix-def:state state_ref="s:uname"/></unix-def:uname_test>
</tests>
<objects>
  <red-def:rpmverifyfile_object id="o:release" version="1"><red-def:filepath>/etc/redhat-release</red-def:filepath></red-def:rpmverifyfile_object>
  <red-def:rpminfo_object id="o:curl" version="1"><red-def:name>curl</red-def:name></red-def:rpminfo_object>
  <red-def:rpminfo_object id="o:wget" version="1"><red-def:name>wget</red-def:name></red-def:rpminfo_object>
  <red-def:rpminfo_object id="o:telnet" version="1"><red-def:name>telnet</red-def:name></red-def:rpminfo_object>
  <ind-def:textfilecontent54_object id="o:module" version="1">
    <ind-def:filepath>/etc/dnf/modules.d/nodejs.module</ind-def:filepath>
    <ind-def:pattern operation="pattern match">\\[nodejs\\][\\w\\W]*</ind-def:pattern>
    <ind-def:instance datatype="int">1</ind-def:instance></ind-def:textfilecontent54_object>
  <unix-def:uname_object id="o:uname" version="1"/>
</objects>
<states>
  <red-def:rpmverifyfile_state id="s:release-name" version="1"><red-def:name operation="pattern match">^redhat-release</red-def:name></red-def:rpmverifyfile_state>
  <red-def:rpmverifyfile_state id="s:release9" version="1"><red-def:name operation="pattern match">^redhat-release</red-def:name>
    <red-def:version operation="pattern match">^9[^\\d]</red-def:version></red-def:rpmverifyfile_state>
  <red-def:rpminfo_state id="s:curl-old" version="1"><red-def:arch datatype="string" operation="pattern match">aarch64|x86_64</red-def:arch>
    <red-def:evr datatype="evr_string" operation="less than">0:7.76.1-29.el9</red-def:evr></red-def:rpminfo_state>
  <red-def:rpminfo_state id="s:signed" version="1"><red-def:signature_keyid operation="equals">199e2f91fd431d51</red-def:signature_keyid></red-def:rpminfo_state>
  <ind-def:textfilecontent54_state id="s:module" version="1"><ind-def:text operation="pattern match">\\nstream\\s*=\\s*18\\b[\\w\\W]*\\nstate\\s*=\\s*(enabled|1|true)</ind-def:text></ind-def:textfilecontent54_state>
  <unix-def:uname_state id="s:uname" version="1"><unix-def:os_release operation="pattern match">5\\.14</unix-def:os_release></unix-def:uname_state>
</states>
</oval_definitions>
"""

DEB = HEAD + "<definitions>" + definition("d:release", "", """
  <criteria><criterion test_ref="t:family"/><criterion test_ref="t:codename"/></criteria>""", "inventory") + definition("d:ssl", "CVE-2026-0010", """
  <criteria><extend_definition definition_ref="d:release"/>
    <criteria operator="OR"><criterion test_ref="t:ssl"/><criterion test_ref="t:other"/></criteria></criteria>
  """, "vulnerability") + """</definitions>
<tests>
  <ind-def:family_test id="t:family" check="at least one" version="1"><ind-def:object object_ref="o:family"/></ind-def:family_test>
  <ind-def:textfilecontent54_test id="t:codename" check="at least one" version="1">
    <ind-def:object object_ref="o:lsb"/><ind-def:state state_ref="s:jammy"/></ind-def:textfilecontent54_test>
  <red-def:dpkginfo_test id="t:ssl" check="at least one" check_existence="at_least_one_exists" version="1">
    <red-def:object object_ref="o:ssl"/><red-def:state state_ref="s:ssl"/></red-def:dpkginfo_test>
  <red-def:dpkginfo_test id="t:other" check="at least one" check_existence="at_least_one_exists" version="1">
    <red-def:object object_ref="o:other"/></red-def:dpkginfo_test>
</tests>
<objects>
  <ind-def:family_object id="o:family" version="1"/>
  <ind-def:textfilecontent54_object id="o:lsb" version="1"><ind-def:filepath>/etc/lsb-release</ind-def:filepath>
    <ind-def:pattern operation="pattern match">^[\\s\\S]*DISTRIB_CODENAME=([a-z]+)$</ind-def:pattern>
    <ind-def:instance datatype="int">1</ind-def:instance></ind-def:textfilecontent54_object>
  <red-def:dpkginfo_object id="o:ssl" version="1"><red-def:name var_ref="v:ssl" var_check="at least one"/></red-def:dpkginfo_object>
  <red-def:dpkginfo_object id="o:other" version="1"><red-def:name var_ref="v:other" var_check="at least one"/></red-def:dpkginfo_object>
</objects>
<states>
  <ind-def:textfilecontent54_state id="s:jammy" version="1"><ind-def:subexpression operation="equals">jammy</ind-def:subexpression></ind-def:textfilecontent54_state>
  <red-def:dpkginfo_state id="s:ssl" version="1"><red-def:evr datatype="debian_evr_string" operation="less than">3.0.2-0ubuntu1.15</red-def:evr></red-def:dpkginfo_state>
</states>
<variables>
  <constant_variable id="v:ssl" version="1" datatype="string"><value>libssl3</value><value>openssl</value></constant_variable>
  <constant_variable id="v:other" version="1" datatype="string"><value>gcc-arm-none-eabi</value></constant_variable>
</variables>
</oval_definitions>
"""


class Stand:
    """Stands in for an image: what is installed, and a plain comparison."""

    def __init__(self, kind, packages, files=None, owners=None):
        self.kind, self.packages, self.files, self.owners = kind, packages, files or {}, owners or {}

    def file(self, path):
        return self.files.get(path)

    def owner(self, path):
        return self.owners.get(path, [])

    def older(self, pairs):
        def key(v):
            v = v.split(":", 1)[-1]
            return [int(p) if p.isdigit() else p for p in v.replace("-", ".").replace("ubuntu", ".").split(".")]
        return {(a, b): (key(a) > key(b)) - (key(a) < key(b)) for a, b in set(pairs)}


def rpm(name, evr, key="199e2f91fd431d51", arch="x86_64"):
    epoch, rest = evr.split(":")
    version, release = rest.rsplit("-", 1)
    return {"name": name, "epoch": epoch, "version": version, "release": release, "arch": arch, "evr": evr, "signature_keyid": key}


def load(text):
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write(text)
    try:
        return oval.Definitions(f.name)
    finally:
        os.remove(f.name)


RELEASE = {"/etc/redhat-release": [dict(rpm("redhat-release", "0:9.4-0.5.el9"), filepath="/etc/redhat-release")]}
MODULE = {"/etc/dnf/modules.d/nodejs.module": "[nodejs]\nname=nodejs\nstream=18\nprofiles=\nstate=enabled\n"}


class Rpm(unittest.TestCase):
    def setUp(self):
        self.defs = load(RPM)

    def verdicts(self, packages, files=None, owners=RELEASE):
        image = Stand("rpm", {p["name"]: [p] for p in packages}, files, owners)
        return {k: v for k, (v, _) in oval.decide(self.defs, image).items()}

    def test_an_old_signed_package_is_vulnerable(self):
        got = self.verdicts([rpm("curl", "0:7.76.1-26.el9")])
        self.assertEqual(got["d:curl"], oval.TRUE)

    def test_a_package_at_the_fix_is_not(self):
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-29.el9")])["d:curl"], oval.FALSE)
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-30.el9")])["d:curl"], oval.FALSE)

    def test_a_package_someone_else_signed_is_not_spoken_for(self):
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-26.el9", key="d36cb86cb86b3716")])["d:curl"], oval.FALSE)
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-26.el9", key="")])["d:curl"], oval.FALSE)

    def test_another_architecture_is_not_spoken_for(self):
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-26.el9", arch="riscv64")])["d:curl"], oval.FALSE)

    def test_another_release_is_not_spoken_for(self):
        eight = {"/etc/redhat-release": [dict(rpm("redhat-release", "0:8.10-0.3.el8"), filepath="/etc/redhat-release")]}
        self.assertEqual(self.verdicts([rpm("curl", "0:7.61.1-1.el8")], owners=eight)["d:curl"], oval.FALSE)

    def test_another_vendors_system_holds_the_way_the_vendor_wrote_it(self):
        # The vendor's "must be installed" test is written to hold on a
        # system whose release file belongs to someone else. That makes
        # the whole definition hold there. It is evaluated as written, as
        # OpenSCAP does; the benchmark uses each file only on its own
        # vendor's images.
        rocky = {"/etc/redhat-release": [dict(rpm("rocky-release", "0:9.3-1.2.el9", key="702d426d350d275d"), filepath="/etc/redhat-release")]}
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-30.el9")], owners=rocky)["d:curl"], oval.TRUE)
        # With no release file at all, nothing in it holds.
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-26.el9")], owners={})["d:curl"], oval.FALSE)

    def test_a_module_stream_is_read_from_its_file(self):
        old = [rpm("curl", "0:7.76.1-26.el9")]
        self.assertEqual(self.verdicts(old, files=MODULE)["d:module"], oval.TRUE)
        self.assertEqual(self.verdicts(old)["d:module"], oval.FALSE)
        other = {"/etc/dnf/modules.d/nodejs.module": MODULE["/etc/dnf/modules.d/nodejs.module"].replace("stream=18", "stream=20")}
        self.assertEqual(self.verdicts(old, files=other)["d:module"], oval.FALSE)

    def test_a_question_about_the_running_kernel_is_not_answered(self):
        old, new = [rpm("curl", "0:7.76.1-26.el9")], [rpm("curl", "0:7.76.1-30.el9")]
        self.assertEqual(self.verdicts(old)["d:kernel"], oval.UNKNOWN)
        self.assertEqual(self.verdicts(new)["d:kernel"], oval.FALSE)      # false and unknown is false
        self.assertEqual(self.verdicts(old)["d:kernel-or"], oval.TRUE)    # true or unknown is true
        self.assertEqual(self.verdicts(new)["d:kernel-or"], oval.UNKNOWN)

    def test_absence_and_negation(self):
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-30.el9")])["d:absent"], oval.TRUE)
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-26.el9")])["d:absent"], oval.FALSE)
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-30.el9"), rpm("telnet", "1:0.17-85.el9")])["d:absent"], oval.FALSE)

    def test_one_definition_can_build_on_another(self):
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-26.el9")])["d:extends"], oval.TRUE)
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-30.el9")])["d:extends"], oval.FALSE)

    def test_a_definition_with_no_tests_says_nothing(self):
        self.assertEqual(self.verdicts([rpm("curl", "0:7.76.1-26.el9")])["d:none"], oval.UNKNOWN)

    def test_what_a_file_names_and_asks_for(self):
        self.assertEqual(oval.named(self.defs)["CVE-2026-0001"], {"curl", "wget"})
        self.assertEqual(oval.keys_asked_for(self.defs), {"199e2f91fd431d51"})
        self.assertTrue(oval.complete(self.defs))


class Deb(unittest.TestCase):
    def verdict(self, version, codename="jammy", name="libssl3"):
        image = Stand("deb", {name: [{"name": name, "evr": version, "arch": "amd64", "version": version}]},
                      {"/etc/lsb-release": "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=%s\n" % codename})
        return oval.decide(load(DEB), image)["d:ssl"][0]

    def test_a_package_from_the_vendors_list_of_binaries(self):
        self.assertEqual(self.verdict("3.0.2-0ubuntu1.12"), oval.TRUE)
        self.assertEqual(self.verdict("3.0.2-0ubuntu1.15"), oval.FALSE)
        self.assertEqual(self.verdict("3.0.2-0ubuntu1.12", name="openssl"), oval.TRUE)
        self.assertEqual(self.verdict("3.0.2-0ubuntu1.12", name="libssl-doc"), oval.FALSE)

    def test_another_release_is_not_spoken_for(self):
        self.assertEqual(self.verdict("3.0.2-0ubuntu1.12", codename="noble"), oval.FALSE)

    def test_a_package_the_vendor_has_not_fixed_holds_by_being_there(self):
        self.assertEqual(self.verdict("1", name="gcc-arm-none-eabi"), oval.TRUE)


if __name__ == "__main__":
    unittest.main()
