package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const responseFixture = `{"schema":"krino.headers/v1","application":"checkout","transport":"https","status":200,"audience":"browser","captured_at":"2026-12-12T00:00:00Z","complete":true,"sensitive":true,"headers":[
    {"name":"Content-Type","value":"text/html; charset=utf-8"},
    {"name":"strict-transport-security","value":"max-age=86400; includeSubDomains"},
    {"name":"Content-Security-Policy","value":"default-src 'none'; frame-ancestors 'self'"},
    {"name":"X-Content-Type-Options","value":"nosniff"},
    {"name":"Cache-Control","value":"no-store"},
    {"name":"Access-Control-Allow-Origin","value":"https://private.invalid:443"},
    {"name":"Vary","value":"Accept, Origin"},
    {"name":"Set-Cookie","value":"redacted=redacted; Secure; HttpOnly; SameSite=Lax"}
]}`

func TestReviewHeadersEvidence(t *testing.T) {
	raw := []byte(responseFixture)
	v, err := ReviewHeaders(raw)
	if err != nil || v.Headers != 8 || v.Application != "checkout" || v.Captured == nil || !v.Complete || v.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || len(v.Findings) > 0 {
		t.Fatalf("invalid projection %+v %v", v, err)
	}
	finding := func(s string, want ...string) {
		t.Helper()
		v, err := ReviewHeaders([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		again, err := ReviewHeaders([]byte(s))
		if err != nil || !reflect.DeepEqual(again, v) {
			t.Fatal("unstable projection")
		}
		var ids []string
		priority := ""
		for _, f := range v.Findings {
			if f.Priority < priority || f.Category != "Application" || f.ID == "" || f.Title == "" || f.Why == "" || f.Verify == "" || f.Action == "" || !strings.Contains(f.Reference, "OWASP") {
				t.Fatal("invalid recommendation")
			}
			ids = append(ids, f.ID)
			priority = f.Priority
		}
		slices.Sort(ids)
		slices.Sort(want)
		if !slices.Equal(ids, want) {
			t.Fatalf("got %v want %v", ids, want)
		}
		doc, err := json.Marshal(v)
		if err != nil || strings.Contains(string(doc), "private.invalid") || strings.Contains(string(doc), "redacted=") {
			t.Fatal("raw header value disclosed")
		}
	}
	modify := func(old, new string) string { return strings.Replace(responseFixture, old, new, 1) }
	finding(modify("https://private.invalid:443", "*"), "cors-any")
	finding(modify("https://private.invalid:443", "null"), "cors-null")
	finding(modify("https://private.invalid:443", `http://private.invalid:88"},{"name":"access-control-allow-credentials","value":"true`), "cors-http")
	finding(modify("Accept, Origin", "Accept"), "vary")
	finding(modify("max-age=86400", "max-age=0"), "hsts")
	finding(modify("max-age=86400", "max-age=86400; max-age=0"), "hsts")
	finding(modify("max-age=86400", "max-age=abc"), "hsts")
	finding(modify("https", "http"), "cleartext")
	finding(modify("Content-Security-Policy", "Content-Security-Policy-Report-Only"), "framing", "csp")
	finding(modify("frame-ancestors 'self'", `frame-ancestors *; frame-ancestors 'none'"},{"name":"X-Frame-Options","value":"DENY`), "framing")
	finding(modify("frame-ancestors 'self'", `frame-ancestors *"},{"name":"Content-Security-Policy","value":"frame-ancestors 'none'`))
	finding(modify("no-store", "public"), "cache")
	finding(modify("SameSite=Lax", "SameSite=None"), "cookie-site")
	finding(modify("SameSite=Lax", `SameSite=Lax"},{"name":"Set-Cookie","value":"redacted=redacted`), "cookie-secure", "cookie-script", "cookie-site")
	finding(modify("nosniff", "unknown"), "nosniff")
	finding(modify("default-src 'none'; frame-ancestors 'self'", `frame-ancestors 'self'"},{"name":"Referrer-Policy","value":"origin, unsafe-url`), "referrer")
}

func TestReviewHeadersOmissions(t *testing.T) {
	api := `{"schema":"krino.headers/v1","application":"catalog","transport":"https","status":200,"audience":"api","complete":true,"headers":[]}`
	for _, c := range []struct{ src, want string }{
		{api, "media nosniff"},
		{strings.Replace(api, "true", "false", 1), "coverage"},
		{strings.Replace(api, "200", "204", 1), ""},
		{strings.Replace(api, "200", "304", 1), ""},
		{strings.Replace(api, "[]", `[{"name":"Content-Type","value":"application/json"}]`, 1), "nosniff"},
		{strings.Replace(api, `true,"headers":[]`, `false,"headers":[{"name":"Access-Control-Allow-Origin","value":"null"}]`, 1), "cors-null coverage"},
	} {
		report, err := ReviewHeaders([]byte(c.src))
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, f := range report.Findings {
			ids = append(ids, f.ID)
		}
		if strings.Join(ids, " ") != c.want {
			t.Errorf("wrong absence logic %v", ids)
		}
	}
}

func TestReviewHeadersRejected(t *testing.T) {
	modify := func(old, new string) string { return strings.Replace(responseFixture, old, new, 1) }
	for _, raw := range []string{
		"{}", responseFixture + responseFixture, strings.Repeat("x", 1<<18),
		modify("no-store", `extension=\"private,no-store,x\"`), modify("max-age=86400", `extension=\"private; max-age=86400; x\"`), modify("checkout", "=private"), modify("checkout", `checkout","url":"private`),
		modify("browser", "other"), modify("200", "101"), modify("true", "null"),
		modify("Content-Type", "Authorization"), modify("Content-Type", " Content-Type"),
		modify("text/html", `hello\r\nprivate`), modify("text/html", "invalid"),
		modify("Vary", "CONTENT-TYPE"), modify("nosniff", `nosniff","value":"private`),
		modify("nosniff", strings.Repeat("x", 8193)), modify("https://private.invalid:443", "https://private.invalid:65536"),
		modify("https://private.invalid:443", "https://private.invalid/path"),
		modify("https://private.invalid:443", "https://user@private.invalid"),
		modify("redacted=redacted", "session=private"), modify("SameSite=Lax", "SameSite=private"),
		modify("SameSite=Lax", "SameSite=Lax; secure"), modify("SameSite=Lax", "SameSite=Lax; Path=/private"),
	} {
		if r, err := ReviewHeaders([]byte(raw)); err != badHeaders || r != nil || strings.Contains(err.Error(), "private") {
			t.Errorf("malformed input accepted: %v", err)
		}
	}
}
