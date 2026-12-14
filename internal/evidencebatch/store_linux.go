package evidencebatch

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// Store holds at most the most recent batch in a directory exclusive to
// one trust scope. The caller retains the encryption key and revocation
// generation outside that directory. Changing either invalidates all hits.
type Store struct {
	dir     string
	aead    cipher.AEAD
	binding []byte
}

const fileName = "evidence.v1"
const maxSealed = 23 << 20

type envelope struct {
	Until   time.Time
	Records map[string][]byte
}

func NewStore(dir, scope string, generation uint64, key [32]byte) (*Store, error) {
	if dir == "" || scope == "" || len(scope) > 256 || generation == 0 || key == [32]byte{} {
		return nil, errors.New("missing cache identity")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Store{dir, aead, fmt.Appendf(nil, "krino/evidence/v1/%d/%s", generation, scope)}, nil
}

func cacheID(key Key) (string, error) {
	for _, field := range []string{key.Subject, key.Feed} {
		digest := strings.TrimPrefix(field, "sha256:")
		if len(digest) != 64 || strings.ToLower(digest) != digest {
			return "", errors.New("expected SHA-256 identity")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return "", errors.New("invalid SHA-256 identity")
		}
	}
	raw, err := json.Marshal(key)
	if err != nil || len(raw) > 4096 {
		return "", errors.New("invalid cache identity")
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// Use only direct children of the opened private directory. Never follow
// links, block on special files or share an unlocked read-modify-write.
func (s *Store) lock() (*os.File, error) {
	fd, err := syscall.Open(s.dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), s.dir)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || int64(st.Uid) != int64(os.Geteuid()) || st.Mode&0777 != 0700 || syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errors.Join(errors.New("private cache directory unsafe or busy"), dir.Close())
	}
	return dir, nil
}

func (s *Store) read(dir int) (envelope, error) {
	var saved envelope
	fd, err := syscall.Openat(dir, fileName, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ENOENT) {
		return saved, nil
	}
	if err != nil {
		return saved, err
	}
	f := os.NewFile(uintptr(fd), fileName)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || int64(st.Uid) != int64(os.Geteuid()) || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0777 != 0600 || st.Nlink != 1 || st.Size > maxSealed || st.Size < int64(s.aead.Overhead()) {
		return saved, errors.New("unsafe evidence file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSealed+1))
	if err != nil || int64(len(data)) != st.Size {
		return saved, errors.New("incomplete evidence file")
	}
	plain, err := s.aead.Open(nil, nil, data, s.binding)
	if err != nil || json.Unmarshal(plain, &saved) != nil || len(saved.Records) > 16 {
		return envelope{}, errors.New("cache authentication failed")
	}
	for _, v := range saved.Records {
		if len(v) == 0 || len(v) > maxBody {
			return envelope{}, errors.New("invalid evidence length")
		}
	}
	return saved, nil
}

func (s *Store) publish(dir int, record envelope) error {
	plain, err := json.Marshal(record)
	if err != nil {
		return err
	}
	ciphertext := s.aead.Seal(nil, nil, plain, s.binding) // #nosec G407 -- NewGCMWithRandomNonce prepends a fresh nonce. TestEvidenceNonceAndScope.
	if len(ciphertext) > maxSealed {
		return errors.New("evidence cache too large")
	}
	const temp = ".evidence.tmp"
	// A prior process may have died before rename. Only unlink our one
	// reserved name while holding the exclusive directory lock.
	if err := syscall.Unlinkat(dir, temp); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	fd, err := syscall.Openat(dir, temp, syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer syscall.Unlinkat(dir, temp)
	f := os.NewFile(uintptr(fd), temp)
	_, err = f.Write(ciphertext)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = syscall.Renameat(dir, temp, dir, fileName); err != nil {
		return err
	}
	return syscall.Fsync(dir)
}

// Invalidate clears local evidence without needing to decrypt it. To
// prevent restoration of a copied file also advance the trusted generation.
func (s *Store) Invalidate() error {
	d, err := s.lock()
	if err != nil {
		return err
	}
	defer d.Close()
	for _, name := range []string{fileName, ".evidence.tmp"} {
		if err = syscall.Unlinkat(int(d.Fd()), name); err != nil && !errors.Is(err, syscall.ENOENT) {
			return err
		}
	}
	return d.Sync()
}

// RunAdaptive requires a trusted, externally validated validity deadline.
// Changed deadlines, expired data and feed changes all cause cache misses.
// No cache error is silently converted to successful coverage.
func (s *Store) RunAdaptive(ctx context.Context, cap Budget, slots int, size int64, until time.Time, tasks []Task) ([]Result, Admission, error) {
	var a Admission
	if len(tasks) > 16 || len(tasks) == 0 || !until.After(time.Now()) {
		return nil, a, errors.New("invalid batch or expired data")
	}
	d, err := s.lock()
	if err != nil {
		return nil, a, err
	}
	defer d.Close()
	prior, err := s.read(int(d.Fd()))
	if err != nil {
		return nil, a, err
	}
	b := Batch{cache: make(map[Key][]byte)}
	ids := make([]string, len(tasks))
	for i, t := range tasks {
		if t.missing && t.Produce == nil {
			continue
		}
		ids[i], err = cacheID(t.Key)
		if err != nil {
			return nil, a, err
		}
		if data, found := prior.Records[ids[i]]; found && prior.Until.Equal(until) {
			b.cache[t.Key] = data
		}
	}
	child, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	results, a, runErr := b.RunAdaptive(child, cap, slots, size, tasks)
	if !until.After(time.Now()) {
		return nil, a, errors.New("data expired during execution")
	}
	if child.Err() != nil {
		return results, a, child.Err()
	}
	if len(results) == 0 {
		return nil, a, runErr
	}
	next := envelope{Until: until.UTC(), Records: make(map[string][]byte)}
	for i, r := range results {
		if r.Status == "complete" {
			next.Records[ids[i]] = r.Evidence
		}
	}
	err = s.publish(int(d.Fd()), next)
	if !until.After(time.Now()) {
		return nil, a, errors.New("data expired during publication")
	}
	return results, a, errors.Join(runErr, err)
}
