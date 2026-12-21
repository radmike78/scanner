package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

func TestDirectoryFloorRestart(t *testing.T) {
	c, _ := fixture(t)
	f, _, claims := testIssuer(t, nil)
	c.Federation = &f
	c.Tenants[0].Members[0].Subject = claims.Subject
	path := filepath.Join(t.TempDir(), "policy")
	floor := filepath.Join(c.State, "directory-floor.json")
	active := directorySnapshot(activeDirectoryEntry(1))
	must(t, fileguard.Store(path, active))
	f.Directory = directoryConfig(path, active)
	srv, err := configure(c)
	must(t, err)
	if _, err := os.Stat(floor); !os.IsNotExist(err) {
		t.Fatal("preflight wrote state")
	}
	p := srv.Handler.(*service).verifier.directory
	if !p.restrictions.allows(p, claims.Subject, 2, nil) {
		t.Fatal("activation")
	}
	c.RequireFloor = true
	denied := directorySnapshot(suspension)
	must(t, fileguard.Store(path, denied))
	if p.restrictions.allows(p, claims.Subject, 3, nil) {
		t.Fatal("ignored suspension")
	}
	must(t, fileguard.Store(path, active))
	if _, err := configure(c); err == nil {
		t.Fatal("restoring original pin bypassed suspension")
	}
	must(t, fileguard.Store(path, denied))
	f.Directory = directoryConfig(path, denied)
	_, err = configure(c)
	must(t, err)
	data, err := os.ReadFile(floor)
	must(t, err)
	must(t, fileguard.Store(floor, bytes.Replace(data, []byte(`"state":"suspended"`), []byte(`"state":"active","checked_after":1`), 1)))
	if _, err := configure(c); err == nil {
		t.Fatal("corrupt floor accepted")
	}
}

func TestDirectoryFloorSignedRestart(t *testing.T) {
	c, _ := fixture(t)
	f, _, claims := testIssuer(t, nil)
	c.Federation = &f
	c.Tenants[0].Members[0].Subject = claims.Subject
	path := filepath.Join(t.TempDir(), "projection")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	now := time.Now().Unix()
	install := func(seq int, active bool) {
		entry := ""
		if active {
			entry = `"subject-1":{"group_id":"group","checked_after":1}`
		}
		payload := []byte(fmt.Sprintf(`{"schema":"krino.directory-sync/v1","revision":%d,"catalog":"alpha","realm":"org","issued_at":%d,"expires_at":%d,"active":{%s}}`, seq, now, now+120, entry))
		doc := []byte(fmt.Sprintf(`{"payload":%q,"signature":%q}`, enc(payload), enc(ed25519.Sign(key, payload))))
		f.Directory = []byte(fmt.Sprintf(`{"realm":"org","max_age_seconds":120,"required_groups":{"subject-1":"group"},"revocations":{"path":%q,"sha256":%q,"signed_sync":{"catalog":"alpha","ed25519":%q}}}`, path, hashHex(doc), enc(pub)))
		must(t, fileguard.Store(path, doc))
	}
	install(2, false)
	srv, err := configure(c)
	must(t, err)
	p := srv.Handler.(*service).verifier.directory
	if !p.restrictions.persist() {
		t.Fatal("initial signed floor")
	}
	c.RequireFloor = true
	_, err = configure(c)
	must(t, err)
	for _, rev := range []int{1, 2} {
		install(rev, true)
		if _, err := configure(c); err == nil {
			t.Fatal("accepted replay or equivocation")
		}
	}
	install(3, true)
	srv, err = configure(c)
	must(t, err)
	p = srv.Handler.(*service).verifier.directory
	if p.restrictions.allows(p, claims.Subject, now, nil) {
		t.Fatal("silently restored suspension")
	}
}
