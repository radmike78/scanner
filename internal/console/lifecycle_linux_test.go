package console

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLifecycle(t *testing.T) {
	c, _ := fixture(t)
	tn := c.Tenants[0]
	ws, err := loadWorkspace(tn, c.State)
	must(t, err)
	actors := tn.Members
	analyst, approver := actors[1], actors[2]
	at := time.Now().UTC()
	tomorrow := at.AddDate(0, 0, 1).Format(time.DateOnly)
	assignment := fields{Owner: analyst.ID, Due: tomorrow}
	exception := fields{Until: tomorrow}
	evidence := fields{Evidence: hashHex([]byte("independently retained synthetic closure artifact"))}
	i := 0
	send := func(actor member, action string, parameters fields, ok bool) {
		t.Helper()
		n := len(ws.events)
		d := decision{fields: parameters, Index: &i, Revision: &n, Action: action, Digest: ws.portfolio.Digest, Subject: subject(ws.portfolio.Findings[i]), Reason: "Synthetic review"}
		data, err := json.Marshal(d)
		must(t, err)
		var decoded decision
		must(t, json.Unmarshal(data, &decoded, json.RejectUnknownMembers(true)))
		if decoded.fields != parameters {
			t.Fatal("missing decision fields")
		}
		e, err := ws.decide(actor, decoded)
		if ok != (err == nil) || e.Key != "" {
			t.Fatalf("%s accepted=%t want=%t (%v)", action, err == nil, ok, err)
		}
		if !ok && len(ws.events) != n {
			t.Fatal("invalid decision committed")
		}
	}
	ws.portfolio.Findings[i].Intelligence.Incident = true
	send(analyst, "request", fields{}, false)
	send(analyst, "assign", assignment, false)
	ws.portfolio.Findings[i].Intelligence.Incident = false
	send(analyst, "assign", fields{Owner: "other", Due: tomorrow}, false)
	send(analyst, "assign", fields{Owner: "viewer", Due: tomorrow}, false)
	send(analyst, "assign", fields{Owner: analyst.ID, Due: "2000-01-01"}, false)
	send(analyst, "assign", assignment, true)
	send(analyst, "exception", fields{Until: "2026-02-31"}, false)
	send(analyst, "exception", exception, true)
	send(approver, "grant", fields{Until: at.AddDate(1, 0, 0).Format(time.DateOnly)}, false)
	send(analyst, "grant", exception, false)
	send(approver, "grant", exception, true)
	send(analyst, "request", fields{}, false)
	if pending(ws.last[0], at.AddDate(0, 0, 2)) != "expired" {
		t.Fatal("continued expired exception")
	}
	send(analyst, "reopen", fields{}, true)
	send(analyst, "request", evidence, false)
	send(analyst, "request", fields{}, true)
	send(approver, "approve", fields{}, true)
	send(analyst, "evidence", fields{Evidence: ws.portfolio.Digest}, false)
	for hash := range ws.sources {
		send(analyst, "evidence", fields{Evidence: hash}, false)
	}
	send(analyst, "evidence", evidence, true)
	send(approver, "return", fields{}, true)
	send(analyst, "evidence", evidence, true)
	send(approver, "close", fields{Evidence: strings.Repeat("a", 64)}, false)
	send(analyst, "close", evidence, false)
	send(approver, "close", evidence, true)
	send(analyst, "assign", assignment, false)
	ws, err = loadWorkspace(tn, c.State)
	must(t, err)
	if ws.last[i].Action != "close" || ws.assignments[i].Due != tomorrow || ws.portfolio.Totals.Gaps != 3 || ws.portfolio.Totals.Instances != 3 {
		t.Fatal("closure altered source claims or lost state")
	}
	send(analyst, "reopen", fields{}, true)
	history, ok := ws.history()
	if !ok || len(history) != 11 {
		t.Fatal("history length", len(history))
	}
	for _, e := range history {
		if e.Key != "" {
			t.Fatal("credential metadata leaked")
		}
	}
}

func TestArchive(t *testing.T) {
	c, _ := fixture(t)
	tn := c.Tenants[0]
	ws, err := loadWorkspace(tn, c.State)
	must(t, err)
	i := 0
	_, err = ws.decide(tn.Members[1], decision{Index: &i, Revision: &i, Action: "request", Digest: ws.portfolio.Digest, Subject: subject(ws.portfolio.Findings[i]), Reason: "Private review history"})
	must(t, err)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		must(t, os.WriteFile(p, data, 0600))
		return p
	}
	raw, err := json.Marshal(c)
	must(t, err)
	configPath := write("config.json", raw)
	cp, err := ExportCheckpoint(configPath, tn.ID)
	must(t, err)
	var anchor Checkpoint
	must(t, json.Unmarshal([]byte(cp), &anchor))
	if anchor.Events != 1 || !keyPattern.MatchString(anchor.SHA256) {
		t.Fatal("invalid checkpoint")
	}
	c.Tenants[0].Checkpoint = &anchor
	saveConfig := func() { b, err := json.Marshal(c); must(t, err); write("config.json", b) }
	saveConfig()
	k := make([]byte, 32)
	_, err = rand.Read(k)
	must(t, err)
	key := write("key", k)
	file := filepath.Join(dir, "backup")
	expected := ""
	must(t, Preflight(configPath))
	run := func(op string, ok bool) {
		t.Helper()
		n, err := Archive(configPath, tn.ID, op, file, key, expected)
		if ok != (err == nil) || ok && n != 1 {
			t.Fatal(op, n, err)
		}
	}
	lock, err := lockState(c.State)
	must(t, err)
	run("backup", false)
	must(t, lock.Close())
	anchor.Events++
	saveConfig()
	if Preflight(configPath) == nil {
		t.Fatal("accepted truncated history")
	}
	if _, err := ExportCheckpoint(configPath, tn.ID); err == nil {
		t.Fatal("regenerated invalid anchor")
	}
	anchor.Events--
	saveConfig()
	run("backup", true)
	run("backup", false)
	run("check", true)
	run("restore", false)
	sealed, err := os.ReadFile(file)
	must(t, err)
	// Identical cleartext and key must generate independent 96-bit nonce prefixes.
	second := filepath.Join(dir, "other-backup")
	_, err = Archive(configPath, tn.ID, "backup", second, key, "")
	must(t, err)
	other, err := os.ReadFile(second)
	must(t, err)
	if len(sealed) < 28 || len(other) != len(sealed) || bytes.Equal(sealed[:12], other[:12]) {
		t.Fatal("backup nonce reuse")
	}
	expected = hashHex(sealed)
	if bytes.Contains(sealed, []byte("Private review history")) {
		t.Fatal("unencrypted history")
	}
	if _, err := Archive(configPath, c.Tenants[1].ID, "check", file, key, expected); err == nil {
		t.Fatal("wrong tenant")
	}
	// Simulate a fresh replacement volume, leaving the original unchanged.
	c.State = filepath.Join(dir, "replacement")
	must(t, os.Mkdir(c.State, 0700))
	raw, err = json.Marshal(c)
	must(t, err)
	write("config.json", raw)
	if Preflight(configPath) == nil {
		t.Fatal("accepted missing anchored ledger")
	}
	expected = ""
	run("restore", false)
	expected = strings.Repeat("a", 64)
	run("restore", false)
	sealed[len(sealed)-1] ^= 1
	write("backup", sealed)
	expected = hashHex(sealed)
	run("restore", false)
	sealed[len(sealed)-1] ^= 1
	write("backup", sealed)
	expected = hashHex(sealed)
	k[0] ^= 1
	write("key", k)
	run("restore", false)
	if entries, _ := os.ReadDir(c.State); len(entries) > 0 {
		t.Fatal("partial restore")
	}
	k[0] ^= 1
	write("key", k)
	digest := anchor.SHA256
	anchor.SHA256 = strings.Repeat("a", 64)
	saveConfig()
	run("check", false)
	run("restore", false)
	anchor.SHA256 = digest
	saveConfig()
	run("restore", true)
	must(t, Preflight(configPath))
	run("restore", false)
	restored, err := loadWorkspace(tn, c.State)
	must(t, err)
	if restored.last[0] != ws.last[0] {
		t.Fatal("lost decision")
	}
}

func TestEnterpriseIdentity(t *testing.T) {
	c, clients := fixture(t)
	serviceOf := func() *service {
		server, err := configure(c)
		must(t, err)
		return server.Handler.(*service)
	}
	cert := func(name string) *x509.Certificate {
		der := clients[name].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
		x, err := x509.ParseCertificate(der)
		must(t, err)
		return x
	}
	now := time.Now().UTC().Truncate(time.Second)
	old, next := cert("viewer"), cert("unassigned")
	uri, _ := url.Parse("spiffe://example.invalid/teams/a/reader")
	m := &c.Tenants[0].Members[0]
	m.URI = uri.String()
	m.Next = hashHex(next.RawSubjectPublicKeyInfo)
	m.Retire = now.Add(time.Minute).Format(time.RFC3339)
	s := serviceOf()
	if _, ok := s.identify(old, now); ok {
		t.Fatal("missing URI")
	}
	old.URIs = []*url.URL{uri}
	if _, ok := s.identify(old, now); !ok {
		t.Fatal("old pin during overlap")
	}
	if _, ok := s.identify(old, now.Add(time.Minute)); ok {
		t.Fatal("retired pin")
	}
	next.URIs = []*url.URL{uri}
	if p, ok := s.identify(next, now); !ok || p.Key != m.Next || p.ID != m.ID {
		t.Fatal("wrong renewal identity")
	}
	c.Revoked = []string{hashHex(next.Raw)}
	if _, ok := serviceOf().identify(next, now); ok {
		t.Fatal("revoked leaf")
	}
	m.Next = c.Tenants[1].Members[0].Key
	if _, err := configure(c); err == nil {
		t.Fatal("cross-tenant key reuse")
	}
	m.Next = hashHex(next.RawSubjectPublicKeyInfo)
	c.Tenants[0].RequireURI = true
	if _, err := configure(c); err == nil {
		t.Fatal("missing required URI")
	}
	for _, raw := range []string{"https://example.invalid/a?b", "spiffe://example.invalid/../a", "spiffe://example.invalid/a%2Fb"} {
		if validURI(raw) {
			t.Fatal("ambiguous URI")
		}
	}
}

func TestCheckpointPrefix(t *testing.T) {
	c, _ := fixture(t)
	ws, err := loadWorkspace(c.Tenants[0], c.State)
	must(t, err)
	i := 0
	d := decision{Index: &i, Revision: &i, Action: "request", Digest: ws.portfolio.Digest, Subject: subject(ws.portfolio.Findings[i]), Reason: "Evidence review"}
	_, err = ws.decide(c.Tenants[0].Members[1], d)
	must(t, err)
	cp, err := ws.checkpoint(1)
	must(t, err)
	rev := 1
	d.Action = "approve"
	d.Revision = &rev
	_, err = ws.decide(c.Tenants[0].Members[2], d)
	must(t, err)
	if !ws.matches(&cp) {
		t.Fatal("valid append rejected")
	}
	ws.events[0].Reason = "rewritten"
	if ws.matches(&cp) {
		t.Fatal("modified event accepted")
	}
	ws.events[0].Reason = d.Reason
	ws.id = "another"
	if ws.matches(&cp) {
		t.Fatal("foreign anchor accepted")
	}
}
