package console

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

const directoryExample = `{"realm":"test-tenant","max_age_seconds":250,"required_groups":{"subject-1":"group-01"}}`

func TestDirectoryPolicy(t *testing.T) {
	for _, raw := range []string{
		"null", "{}", "[]",
		`{"realm":"test","max_age_seconds":300,"required_groups":{}}`,
		`{"realm":"test","max_age_seconds":301,"required_groups":{"user":"group"}}`,
		`{"realm":"test","max_age_seconds":1,"required_groups":{"user":"*"}}`,
		`{"realm":"test","max_age_seconds":1,"required_groups":{"user":"group","user":"other"}}`,
		`{"realm":"test","max_age_seconds":1,"required_groups":{"user":"group"},"role":"approver"}`,
	} {
		var cfg federation
		err := json.Unmarshal([]byte(`{"directory":`+raw+`}`), &cfg)
		if err == nil {
			if _, err = parseDirectory(cfg.Directory); err == nil {
				t.Fatalf("accepted policy %s", raw)
			}
		}
	}
	c, _ := fixture(t)
	f, _, claims := testIssuer(t, []byte("certificate"))
	f.Directory = []byte(directoryExample)
	c.Federation = &f
	if _, err := configure(c); err == nil {
		t.Fatal("accepted stale subject")
	}
	c.Tenants[0].Members[0].Subject = claims.Subject
	if _, err := configure(c); err != nil {
		t.Fatal(err)
	}
	c.Tenants[1].Members[0].Subject = "unmapped"
	if _, err := configure(c); err == nil {
		t.Fatal("incomplete directory coverage")
	}
}

func TestDirectoryToken(t *testing.T) {
	der := []byte("certificate")
	f, key, c := testIssuer(t, der)
	ordinary, err := newVerifier(f)
	must(t, err)
	f.Directory = []byte(directoryExample)
	v, err := newVerifier(f)
	must(t, err)
	now := time.Unix(c.Issued+1, 0)
	good := directoryMembership{Realm: "test-tenant", Group: "group-01", Checked: c.Expires - 250, Until: c.Expires}
	allows := func(auth *verifier, m directoryMembership) bool {
		c.Directory, err = json.Marshal(m)
		must(t, err)
		raw, err := json.Marshal(c)
		must(t, err)
		return auth.allows(http.Header{"Authorization": {bearer(key, []byte(accessJOSE), raw)}}, c.Subject, der, now)
	}
	if !allows(v, good) || allows(ordinary, good) {
		t.Fatal("directory opt-in")
	}
	for _, change := range []func(*directoryMembership){
		func(m *directoryMembership) { m.Checked-- },
		func(m *directoryMembership) { m.Checked = c.Issued + 1 },
		func(m *directoryMembership) { m.Until-- },
		func(m *directoryMembership) { m.Realm = "other" },
		func(m *directoryMembership) { m.Group = "GROUP-01" },
	} {
		m := good
		change(&m)
		if allows(v, m) {
			t.Fatal("accepted mismatched or expired directory observation")
		}
	}
	c.Directory = nil
	raw, err := json.Marshal(c)
	must(t, err)
	for _, prefix := range []string{`{`, `{"directory":null,`, `{"directory":{"role":"admin"},`} {
		payload := append([]byte(prefix), raw[1:]...)
		token := bearer(key, []byte(accessJOSE), payload)
		if v.allows(http.Header{"Authorization": {token}}, c.Subject, der, now) {
			t.Fatal("invalid directory claim")
		}
		if prefix != "{" && ordinary.allows(http.Header{"Authorization": {token}}, c.Subject, der, now) {
			t.Fatal("legacy profile accepted extra claim")
		}
	}
}

func TestDirectoryTLS(t *testing.T) {
	cfg, clients := fixture(t)
	cert := clients["monitor"].Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
	f, key, c := testIssuer(t, cert)
	f.Directory = []byte(directoryExample)
	cfg.Federation = &f
	for i, m := range cfg.Tenants[0].Members {
		if m.Role == "monitor" {
			cfg.Tenants[0].Members[i].Subject = c.Subject
		}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	cfg.Port = ln.Addr().(*net.TCPAddr).Port
	srv, err := configure(cfg)
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	defer func() {
		srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	call := func(client, path, group string, want int) {
		t.Helper()
		req, err := http.NewRequest("GET", "https://"+srv.Addr+path, nil)
		must(t, err)
		req.Header.Set("X-Directory-Group", "group-01")
		c.Directory = nil
		if group != "" {
			c.Directory, err = json.Marshal(directoryMembership{Realm: "test-tenant", Group: group, Checked: c.Issued, Until: c.Expires})
			must(t, err)
		}
		raw, err := json.Marshal(c)
		must(t, err)
		req.Header.Set("Authorization", bearer(key, []byte(accessJOSE), raw))
		res, err := clients[client].Do(req)
		must(t, err)
		defer res.Body.Close()
		response, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want || bytes.Contains(response, []byte("group-01")) || bytes.Contains(response, []byte(c.Subject)) {
			t.Fatal("unexpected directory decision", res.StatusCode, want)
		}
	}
	call("monitor", "/metrics", "group-01", 200)
	call("monitor", "/metrics", "group-02", 403)
	call("monitor", "/metrics", "", 403)
	call("monitor", "/", "group-01", 403)
	call("second-monitor", "/metrics", "group-01", 403)
}
