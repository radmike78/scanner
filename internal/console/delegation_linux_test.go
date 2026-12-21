package console

import (
	"crypto/x509"
	"net/http"
	"testing"
	"time"
)

func TestBoundedExceptionDelegation(t *testing.T) {
	c, clients := fixture(t)
	tn := c.Tenants[0]
	ws, err := loadWorkspace(tn, c.State)
	must(t, err)
	person, analyst, sponsor := tn.Members[0], tn.Members[1], tn.Members[2]
	now := time.Now().UTC()
	due := now.Add(48 * time.Hour).Format(time.DateOnly)
	idx, rev := 0, 0
	dec := decision{fields: fields{Owner: analyst.ID, Due: due}, Subject: subject(ws.portfolio.Findings[0]), Digest: ws.portfolio.Digest, Index: &idx, Revision: &rev, Action: "assign", Reason: "bounded review"}
	_, err = ws.decide(analyst, dec)
	must(t, err)
	rev++
	dec.Action = "exception"
	dec.fields = fields{Until: due}
	_, err = ws.decide(analyst, dec)
	must(t, err)
	rev++
	person.Role = "delegate"
	d := exceptionMandate{Start: now.Add(-time.Second), End: now.Add(time.Hour), Sponsor: sponsor.ID, Digest: dec.Digest, Revision: rev, Subject: dec.Subject}
	person.Delegation = &d
	tn.Members[0] = person
	if _, err = configure(c); err == nil {
		t.Fatal("unanchored delegation")
	}
	prefix, err := ws.checkpoint(rev)
	must(t, err)
	c.Tenants[0].Checkpoint = &prefix
	for _, mutate := range []func(*exceptionMandate){
		func(b *exceptionMandate) { b.End = b.Start.Add(8 * 24 * time.Hour) },
		func(b *exceptionMandate) { b.End = b.Start },
		func(b *exceptionMandate) { b.Sponsor = "other" },
		func(b *exceptionMandate) { b.Sponsor = analyst.ID },
		func(b *exceptionMandate) { b.Sponsor = person.ID },
		func(b *exceptionMandate) { b.Revision++ },
		func(b *exceptionMandate) { b.Subject = hashHex(nil) },
		func(b *exceptionMandate) { b.Digest = hashHex(nil) },
	} {
		bad := d
		mutate(&bad)
		tn.Members[0].Delegation = &bad
		if _, err = configure(c); err == nil {
			t.Fatal("invalid delegation accepted")
		}
	}
	tn.Members[0] = person
	server, err := configure(c)
	must(t, err)
	service := server.Handler.(*service)
	raw := clients[person.ID].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
	leaf, err := x509.ParseCertificate(raw)
	must(t, err)
	if _, ok := service.identify(leaf, d.End); ok {
		t.Fatal("accepted expired delegation")
	}
	if _, ok := service.identify(leaf, d.Start.Add(-time.Nanosecond)); ok {
		t.Fatal("accepted early delegation")
	}
	who, ok := service.identify(leaf, now)
	if !ok {
		t.Fatal("active delegation refused")
	}
	ws = who.ws
	dec.Action = "reopen"
	dec.fields = fields{}
	if _, err = ws.decide(who.member, dec); err != errAuthorization {
		t.Fatal("delegate reopened review", err)
	}
	dec.Action = "grant"
	dec.fields = fields{Until: due}
	e, err := ws.decide(who.member, dec)
	must(t, err)
	if e.Actor != person.ID || e.DelegatedBy != sponsor.ID || e.Key != "" {
		t.Fatal("delegation attribution")
	}
	rev++
	if _, err = ws.decide(who.member, dec); err != errAuthorization {
		t.Fatal("replayed delegation")
	}
	ws, err = loadWorkspace(tn, c.State)
	must(t, err)
	if ws.last[0].DelegatedBy != sponsor.ID {
		t.Fatal("missing grant history")
	}
}
