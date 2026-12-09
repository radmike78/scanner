package oracleoval

import (
	"strings"
	"testing"
)

// Shaped like the real feed: the definition's criteria point at tests, the
// tests at an object (the package) and a state (less than the fixed build).
// Signature and architecture tests carry no version and are ignored.
const sample = `<oval_definitions>
<definitions>
<definition id="oval:com.oracle.elsa:def:2026110564" version="501" class="patch">
<metadata><title>ELSA-2026-110564:  valkey security update (IMPORTANT)</title>
<affected family="unix"><platform>Oracle Linux 9</platform></affected>
<reference source="elsa" ref_id="ELSA-2026-110564" ref_url="x"/>
<reference source="CVE" ref_id="CVE-2026-130822" ref_url="x"/>
<advisory><severity>IMPORTANT</severity><issued date="2026-12-08"/></advisory></metadata>
<criteria operator="AND">
 <criterion test_ref="oval:t:1" comment="Oracle Linux 9 is installed"/>
 <criteria operator="OR"><criteria operator="AND">
  <criterion test_ref="oval:t:3" comment="valkey is earlier than 0:8.1.12-1.el9_9"/>
  <criterion test_ref="oval:t:4" comment="valkey is signed with the Oracle Linux 9 key"/>
 </criteria></criteria>
</criteria>
</definition>
<definition id="oval:com.oracle.elsa:def:1" class="inventory"><metadata><title>inventory</title></metadata></definition>
</definitions>
<tests>
 <rpminfo_test id="oval:t:1"><object object_ref="oval:o:1"/><state state_ref="oval:s:1"/></rpminfo_test>
 <rpminfo_test id="oval:t:3"><object object_ref="oval:o:3"/><state state_ref="oval:s:3"/></rpminfo_test>
 <rpminfo_test id="oval:t:4"><object object_ref="oval:o:3"/><state state_ref="oval:s:4"/></rpminfo_test>
</tests>
<objects>
 <rpminfo_object id="oval:o:1"><name>oraclelinux-release</name></rpminfo_object>
 <rpminfo_object id="oval:o:3"><name>valkey</name></rpminfo_object>
</objects>
<states>
 <rpminfo_state id="oval:s:1"><version operation="pattern match">^9</version></rpminfo_state>
 <rpminfo_state id="oval:s:3"><evr datatype="evr_string" operation="less than">0:8.1.12-1.el9_9</evr></rpminfo_state>
 <rpminfo_state id="oval:s:4"><signature_keyid operation="equals">8d8b756f</signature_keyid></rpminfo_state>
</states>
</oval_definitions>`

func TestParse(t *testing.T) {
	advs, err := Parse(strings.NewReader(sample))
	if err != nil || len(advs) != 1 {
		t.Fatalf("%d %v", len(advs), err)
	}
	a := advs[0]
	if a.ID != "ELSA-2026-110564" || a.Release != "9" || a.Severity != "IMPORTANT" || strings.Join(a.CVEs, ",") != "CVE-2026-130822" ||
		len(a.Fixed) != 1 || a.Fixed["valkey"] != "0:8.1.12-1.el9_9" {
		t.Fatalf("%+v", a)
	}
}
