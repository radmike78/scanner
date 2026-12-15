package evidencebatch

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSealedRestart(t *testing.T) {
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	var key [32]byte
	_, err := rand.Read(key[:])
	check(t, err)
	until := time.Now().Add(time.Hour)
	j := task("example")
	j.Key.Subject = "sha256:" + strings.Repeat("a", 64)
	j.Key.Feed = strings.Repeat("b", 64)
	open := func(generation uint64) *Store {
		s, err := NewStore(dir, "private", generation, key)
		check(t, err)
		return s
	}
	run := func(hit bool) {
		t.Helper()
		r, _, err := open(1).RunAdaptive(t.Context(), j.Need, 1, 10, until, []Task{j})
		check(t, err)
		if r[0].Cached != hit || string(r[0].Evidence) != "evidence" {
			t.Fatal("wrong evidence", r)
		}
	}
	run(false)
	check(t, os.WriteFile(filepath.Join(dir, ".evidence.tmp"), []byte("interrupted"), 0600))
	run(true)
	j.Key.Feed = strings.Repeat("c", 64)
	run(false)
	until = until.Add(-time.Minute)
	run(false)
	path := filepath.Join(dir, fileName)
	data, err := os.ReadFile(path)
	check(t, err)
	if bytes.Contains(data, []byte("evidence")) || bytes.Contains(data, []byte(j.Key.Subject)) {
		t.Fatal("plaintext cache")
	}
	reject := func(s *Store) {
		t.Helper()
		if r, _, err := s.RunAdaptive(t.Context(), j.Need, 1, 10, until, []Task{j}); err == nil || r != nil {
			t.Fatal("unsafe cache accepted")
		}
	}
	reject(open(2))
	other, err := NewStore(dir, "other", 1, key)
	check(t, err)
	reject(other)
	data[len(data)-1] ^= 1
	check(t, os.WriteFile(path, data, 0600))
	reject(open(1))
	check(t, open(1).Invalidate())
	run(false)
	check(t, os.Chmod(dir, 0755))
	reject(open(1))
	check(t, os.Chmod(dir, 0700))
	check(t, os.Remove(path))
	check(t, os.Symlink("missing", path))
	reject(open(1))
	check(t, os.Remove(path))
	check(t, syscall.Mkfifo(path, 0600))
	reject(open(1))
	check(t, open(1).Invalidate())
	until = time.Now().Add(-time.Second)
	reject(open(1))
}

func TestPartialRestart(t *testing.T) {
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	var key [32]byte
	_, err := rand.Read(key[:])
	check(t, err)
	s, err := NewStore(dir, "private", 1, key)
	check(t, err)
	jobs := []Task{task("first"), task("second")}
	for i := range jobs {
		jobs[i].Key.Subject = strings.Repeat("a", 64)
		jobs[i].Key.Feed = strings.Repeat("b", 64)
	}
	jobs[1].Produce = func(context.Context) ([]byte, error) { return []byte("discard"), errors.New("failed") }
	until := time.Now().Add(time.Hour)
	out, _, err := s.RunAdaptive(t.Context(), jobs[0].Need, 1, 1, until, jobs)
	if err == nil || out[0].Status != "complete" || out[1].Status != "failed" {
		t.Fatal(out, err)
	}
	jobs[1].Produce = jobs[0].Produce
	out, _, err = s.RunAdaptive(t.Context(), jobs[0].Need, 1, 1, until, jobs)
	check(t, err)
	if !out[0].Cached || out[1].Cached {
		t.Fatal(out)
	}
}

func TestEvidenceNonceAndScope(t *testing.T) {
	var key [32]byte
	_, err := rand.Read(key[:])
	check(t, err)
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	s, err := NewStore(dir, "tenant", 1, key)
	check(t, err)
	if s.aead.NonceSize() != 0 || s.aead.Overhead() != 28 {
		t.Fatal("random nonce contract changed")
	}
	d, err := s.lock()
	check(t, err)
	defer d.Close()
	var first []byte
	data := envelope{Until: time.Now().Add(time.Hour), Records: map[string][]byte{"test": []byte("evidence")}}
	for i := 0; i < 2; i++ {
		check(t, s.publish(int(d.Fd()), data))
		raw, err := os.ReadFile(filepath.Join(dir, fileName))
		check(t, err)
		if len(raw) < 28 || bytes.Equal(first, raw[:12]) {
			t.Fatal("missing or repeated nonce")
		}
		first = raw[:12]
		if _, err := s.read(int(d.Fd())); err != nil {
			t.Fatal(err)
		}
		if _, err := s.aead.Open(nil, nil, raw, []byte("foreign")); err == nil {
			t.Fatal("foreign binding accepted")
		}
	}
}

func TestImageCoverageAndReplay(t *testing.T) {
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	var key [32]byte
	_, err := rand.Read(key[:])
	check(t, err)
	const platform = "linux/amd64"
	id := "sha256:" + strings.Repeat("a", 64)
	list := []Task{task("clair"), task("trivy"), task("krino"), task("grype")}
	for i := range list {
		list[i].Validate = func(_ Key, data []byte) error {
			if string(data) != "evidence" {
				return ErrPartial
			}
			return nil
		}
		list[i].Issued = time.Now().Add(-time.Hour)
		list[i].Expires = time.Now().Add(time.Hour)
		list[i].Key.Subject = id
		list[i].Key.Platform = platform
		list[i].Key.Config = strings.Repeat("c", 64)
		list[i].Key.Inventory = strings.Repeat("d", 64)
		list[i].Key.Feed = strings.Repeat("b", 64)
	}
	until := time.Now().Add(time.Hour)
	run := func(jobs []Task, complete bool) []Result {
		t.Helper()
		plan, err := ImageTasks(id, platform, jobs)
		check(t, err)
		store, err := NewStore(dir, "blue", 1, key)
		check(t, err)
		out, _, err := store.RunAdaptive(t.Context(), Budget{1000, 64, 8}, 4, 10, until, plan)
		if len(out) != 4 || complete && err != nil || !complete && !errors.Is(err, ErrIncomplete) {
			t.Fatal("unexpected coverage", err)
		}
		return out
	}
	run(list, true)
	partial := run(list[1:], false)
	if !partial[0].Cached || partial[3].Cached || partial[3].Status != "unavailable" || len(partial[3].Evidence) != 0 {
		t.Fatal("masked absent producer")
	}
	list[1].Key.Feed = strings.Repeat("c", 64)
	resumed := run(list, true)
	if resumed[0].Cached || !resumed[1].Cached || resumed[3].Cached {
		t.Fatal("incorrect invalidation")
	}
	list[0].Key.Inventory = strings.Repeat("e", 64)
	if got := run(list, true); got[3].Cached || !got[0].Cached {
		t.Fatal("substituted reference inventory")
	}
	list[0].Validate = func(Key, []byte) error { return ErrStale }
	if got := run(list, false); got[3].Status != "stale" || got[3].Cached || got[3].Evidence != nil {
		t.Fatal("stale replay")
	}
	list[0].Validate = nil
	if _, err := ImageTasks(id, platform, list); err == nil {
		t.Fatal("missing mandatory image validator")
	}
	list[0].Validate = list[1].Validate
	if got := run(list, true); got[3].Cached {
		t.Fatal("stale record persisted")
	}
	for _, k := range []string{"subject", "platform", "feed", "unknown", "duplicate", "inventory", "configuration"} {
		bad := list[0]
		switch k {
		case "inventory":
			bad.Key.Inventory = ""
		case "configuration":
			bad.Key.Config = "invalid"
		case "subject":
			bad.Key.Subject = "sha256:" + strings.Repeat("b", 64)
		case "platform":
			bad.Key.Platform = "linux/arm64"
		case "feed":
			bad.Key.Feed = "unknown"
		case "unknown":
			bad.Key.Engine = "unsupported"
		case "duplicate":
			bad.Key.Engine = "trivy"
		}
		if _, err := ImageTasks(id, platform, []Task{bad, list[1]}); err == nil {
			t.Error("accepted invalid " + k)
		}
	}
}
