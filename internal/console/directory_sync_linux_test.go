package console

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

func TestSignedDirectorySynchronization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "projection")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	now := time.Now().Unix()
	enc := base64.RawURLEncoding.EncodeToString
	doc := func(seq int, cat, active string, stamp int64) []byte {
		payload := []byte(fmt.Sprintf(`{"schema":"krino.directory-sync/v1","revision":%d,"catalog":%q,"realm":"org","issued_at":%d,"expires_at":%d,"active":{%s}}`, seq, cat, stamp, stamp+120, active))
		return []byte(fmt.Sprintf(`{"payload":%q,"signature":%q}`, enc(payload), enc(ed25519.Sign(key, payload))))
	}
	a := `"a":{"group_id":"group-a","checked_after":1}`
	b := `"b":{"group_id":"group-b","checked_after":2}`
	first := doc(1, "alpha", a+","+b, now)
	cfg := []byte(fmt.Sprintf(`{"realm":"org","max_age_seconds":120,"required_groups":{"a":"group-a","b":"group-b"},"revocations":{"path":%q,"sha256":%q,"signed_sync":{"catalog":"alpha","ed25519":%q}}}`, path, hashHex(first), enc(pub)))
	must(t, fileguard.Store(path, first))
	p, err := parseDirectory(cfg)
	must(t, err)
	check := func(doc []byte, wantA, wantB bool) {
		t.Helper()
		must(t, fileguard.Store(path, doc))
		if p.restrictions.allows(p, "a", now, nil) != wantA || p.restrictions.allows(p, "b", now, nil) != wantB {
			t.Fatal("wrong authorization")
		}
	}
	check(first, true, true)
	check(doc(2, "beta", a+","+b, now), false, false)
	check(doc(2, "alpha", a+","+b, now-400), false, false)
	check(directorySnapshot(activeDirectoryEntry(now-80)), false, false)
	bad := doc(2, "alpha", a+","+b, now)
	bad[len(bad)-8] ^= 2
	check(bad, false, false)
	check(doc(2, "alpha", b, now), false, true)
	check(first, false, false)
	check(doc(3, "alpha", a+","+b, now), false, true)
	if _, err = parseDirectory(cfg); err == nil {
		t.Fatal("unapproved restart accepted")
	}
	if p.restrictions.applySigned(p, nil, p.restrictions.digest, now+120) {
		t.Fatal("expired status file accepted")
	}
	check(doc(4, "alpha", a+`,"b":{"group_id":"wrong","checked_after":2}`, now), false, false)
}
