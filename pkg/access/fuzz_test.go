package access

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// The readers below take bytes from outside Krino: a directory's replies, a
// provider's signed statement, and what somebody typed at the sign-in page.
// Whatever arrives, each must answer or refuse. None may panic, hang, or
// let what was typed become part of a search.

// walkTLV reads everything inside a value, as the directory client would.
func walkTLV(t tlv, depth int) {
	if depth > 64 || !t.compound {
		return
	}
	kids, err := t.children()
	if err != nil {
		return
	}
	for _, k := range kids {
		walkTLV(k, depth+1)
	}
}

func FuzzDirectoryReply(f *testing.F) {
	f.Add(berSeq(berNum(2, 1), ber(berApplication, 1, true, berNum(10, 0), berStr(""), berStr(""))))
	f.Add(berSeq(berNum(2, 2), ber(berApplication, 4, true, berStr("uid=a,dc=b"), berSeq(berSeq(berStr("cn"), ber(berUniversal, 17, true, berStr("A")))))))
	f.Add([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x1f, 0xff, 0xff, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, rest, err := parseTLV(data); err == nil {
			if len(rest) > len(data) {
				t.Fatalf("more left over (%d) than was given (%d)", len(rest), len(data))
			}
			walkTLV(v, 0)
			_, _ = resultCode(v)
		}
		// The same bytes as they arrive from a connection, one reply after
		// another, never holding more than a reply is allowed to be.
		r := bufio.NewReader(bytes.NewReader(data))
		for range 64 {
			v, err := readTLV(r)
			if err != nil {
				break
			}
			walkTLV(v, 0)
		}
	})
}

func FuzzDirectoryFilter(f *testing.F) {
	for _, s := range []string{"(uid=%s)", "(&(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)))", "(member:1.2.840.113556.1.4.1941:=%s)", "(!(cn=a*b*))", "((", "(a=\\zz)", ")(", "(cn=*)"} {
		f.Add(s, "grace")
	}
	f.Add("(uid=%s)", "*)(uid=*))(|(uid=*")
	f.Add("(uid=%s)", "a\\29b\x00")
	f.Fuzz(func(t *testing.T, filter, typed string) {
		_, _ = compileFilter(filter)
		// What somebody types can only ever be compared with. Put into a
		// filter that tests one thing, the filter still tests one thing,
		// and what it tests against is exactly what was typed.
		built, err := compileFilter(strings.ReplaceAll("(uid=%s)", "%s", ldapEscape(typed)))
		if err != nil {
			t.Fatalf("a typed name broke the filter: %q: %v", typed, err)
		}
		v, rest, err := parseTLV(built)
		if err != nil || len(rest) != 0 {
			t.Fatalf("the filter built from %q is not one filter", typed)
		}
		if v.class != berContext || v.tag != 3 {
			t.Fatalf("the filter built from %q is no longer a plain comparison: class %d tag %d", typed, v.class, v.tag)
		}
		kv, err := v.children()
		if err != nil || len(kv) != 2 || string(kv[0].value) != "uid" || string(kv[1].value) != typed {
			t.Fatalf("the filter built from %q compares something else: %d parts", typed, len(kv))
		}
	})
}

func FuzzProviderXML(f *testing.F) {
	for _, s := range []string{
		`<a xmlns="u:a"><b xmlns=""><c/></b></a>`,
		`<p:a xmlns:p="u:p" p:x="1">t<!-- c --><![CDATA[<x>]]></p:a>`,
		`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`,
		`<?xml version="1.0" encoding="UTF-16"?><a/>`,
		`<a><b></a></b>`,
		`<a x="1" x="2"/>`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		root, err := parseXML(data)
		if err != nil {
			return
		}
		// Whatever was read can be walked and asked about without surprise.
		seen := 0
		root.walk(func(n *xnode) {
			seen++
			_ = n.text()
			_ = n.attr("ID")
			_ = n.one(nsSAML, "Assertion")
		})
		if seen > xmlNodes+1 {
			t.Fatalf("read %d elements, more than the limit of %d", seen, xmlNodes)
		}
		// A provider's metadata goes through the same reader.
		_, _ = ParseIDPMetadata(data)
	})
}

// A statement is believed only after every check. Arbitrary bytes posted to
// the console are never believed, and never bring it down.
func FuzzSAMLStatement(f *testing.F) {
	i := newIDP(&testing.T{})
	s := i.provider(nil)
	good := i.response(statement{request: "_r"})
	f.Add([]byte(good))
	f.Add([]byte(strings.Replace(good, "Ada.L@corp.example", "root@corp.example", 1)))
	f.Add([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		id, err := s.verify(doc, "_another-request")
		if err == nil {
			t.Fatalf("a statement for a sign-in nobody began was believed: %+v", id)
		}
	})
}
