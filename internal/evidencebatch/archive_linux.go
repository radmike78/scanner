package evidencebatch

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

const (
	archiveMagic   = "krino-originals/v1\n"
	chunkSize      = 64 << 10
	objectLimit    = 128 << 20
	aggregateLimit = 2 << 30
)

var badArchive = errors.New("invalid or inaccessible private image evidence")

// Archive is sequential and scoped to one authenticated snapshot. Never
// construct it from upload parameters. Publish only after the full policy,
// original hashes and expiry have been checked. Always defer Close.
type Archive struct {
	archiveFile
	source  *os.Root
	aead    cipher.AEAD
	total   int64
	ordinal int
	active  bool
	restore *archiveFile
}

type archiveFile struct {
	root       *os.Root
	file       *os.File
	temp, name string
}

func (a *archiveFile) stage(prefix string) error {
	name := prefix + rand.Text()
	f, err := a.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return badArchive
	}
	a.file, a.temp = f, name
	return nil
}

func readSecret(path string) ([32]byte, error) {
	var key [32]byte
	parent, err := fileguard.LocalRoot(filepath.Dir(path), false)
	if err != nil {
		return key, badArchive
	}
	defer parent.Close()
	f, size, err := fileguard.LocalFile(parent, filepath.Base(path), 32, true)
	if err != nil {
		return key, badArchive
	}
	defer f.Close()
	if _, err = io.ReadFull(f, key[:]); err != nil || size != 32 || key == [32]byte{} {
		return key, badArchive
	}
	return key, nil
}

// OpenArchive starts a write-once capture from an approved private directory
// of SHA-256 named objects, or a read-only replay when source is empty.
func OpenArchive(path, keyPath, tenant, source, snapshot, policy string) (_ *Archive, failure error) {
	if tenant == "" || len(tenant) > 128 || strings.ContainsRune(tenant, 0) || len(snapshot) != 64 || len(policy) != 64 || filepath.Base(path) == "." || filepath.Base(path) == ".." {
		return nil, badArchive
	}
	key, err := readSecret(keyPath)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	a := &Archive{archiveFile: archiveFile{name: filepath.Base(path)}}
	defer func() {
		if failure != nil {
			failure = errors.Join(failure, a.Close())
		}
	}()
	a.root, err = fileguard.LocalRoot(filepath.Dir(path), true)
	if err != nil {
		return nil, badArchive
	}
	var salt [32]byte
	if source != "" {
		a.source, err = fileguard.LocalRoot(source, true)
		if err != nil {
			return nil, badArchive
		}
		if err = a.stage(".originals-"); err != nil {
			return nil, err
		}
		rand.Read(salt[:])
		if _, err = a.file.Write(append([]byte(archiveMagic), salt[:]...)); err != nil {
			return nil, badArchive
		}
	} else {
		a.file, _, err = fileguard.LocalFile(a.root, a.name, aggregateLimit+(4<<20), true)
		if err != nil {
			return nil, badArchive
		}
		header := make([]byte, len(archiveMagic))
		if _, err = io.ReadFull(a.file, header); err != nil || string(header) != archiveMagic {
			return nil, badArchive
		}
		if _, err = io.ReadFull(a.file, salt[:]); err != nil {
			return nil, badArchive
		}
	}
	// Distinct archive key per capture. Never reuse a master key for the
	// batch cache, signatures or any other purpose.
	derived, err := hkdf.Key(sha256.New, key[:], salt[:], archiveMagic+tenant+"\x00"+snapshot+policy, 32)
	if err != nil {
		return nil, badArchive
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	a.aead, err = cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// Restore requests one object by digest, never an embedded filename.
// Plaintext stays in a private staging file until the entire signed
// projection and archive have passed verification.
func (a *Archive) Restore(path string) error {
	name := filepath.Base(path)
	if len(name) != 64 || strings.ToLower(name) != name || a.restore != nil || a.source != nil || a.ordinal != 0 {
		return badArchive
	}
	if _, err := hex.DecodeString(name); err != nil {
		return badArchive
	}
	root, err := fileguard.LocalRoot(filepath.Dir(path), true)
	if err != nil {
		return badArchive
	}
	a.restore = &archiveFile{root: root, name: name}
	return nil
}

type objectReader struct {
	a         *Archive
	source    *os.File
	output    *os.File
	binding   string
	remaining int64
	index     int
	data      []byte
}

// Original implements the signed coverage reader. The caller must consume
// and verify each object in policy order before opening the next one.
func (a *Archive) Original(asset, engine, kind, pin string) (io.ReadCloser, error) {
	if a.active || a.file == nil || a.ordinal >= 8000 || len(pin) != 64 {
		return nil, badArchive
	}
	if _, err := hex.DecodeString(pin); err != nil {
		return nil, badArchive
	}
	a.active = true
	r := &objectReader{a: a}
	if dest := a.restore; dest != nil && pin == dest.name && dest.file == nil {
		if err := dest.stage(".restore-"); err != nil {
			return nil, err
		}
		r.output = dest.file
	}
	var size int64
	var err error
	if a.source != nil {
		r.source, size, err = fileguard.LocalFile(a.source, pin, objectLimit, true)
		if err != nil {
			return nil, badArchive
		}
		err = binary.Write(a.file, binary.BigEndian, size)
	} else {
		err = binary.Read(a.file, binary.BigEndian, &size)
	}
	if err != nil || size < 1 || size > objectLimit || size > aggregateLimit-a.total {
		if r.source != nil {
			return nil, errors.Join(badArchive, r.source.Close())
		}
		return nil, badArchive
	}
	r.binding = fmt.Sprintf("%d/%d/%s/%s/%s/%s", a.ordinal, size, asset, engine, kind, pin)
	r.remaining = size
	a.total += size
	a.ordinal++
	return r, nil
}

// A fixed-size frame carries a fresh nonce and tag. Bind the exact length,
// object identity, order and frame index to reject truncation and splicing.
func (r *objectReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if len(r.data) == 0 {
		if r.remaining == 0 {
			return 0, io.EOF
		}
		n := int(min(r.remaining, chunkSize))
		a := r.a
		nonce := make([]byte, a.aead.NonceSize())
		aad := fmt.Appendf(nil, "%s/%d", r.binding, r.index)
		if r.source != nil {
			plain := make([]byte, n)
			if _, err := io.ReadFull(r.source, plain); err != nil {
				return 0, badArchive
			}
			rand.Read(nonce)
			frame := a.aead.Seal(nil, nonce, plain, aad)
			if _, err := a.file.Write(nonce); err != nil {
				return 0, badArchive
			}
			if _, err := a.file.Write(frame); err != nil {
				return 0, badArchive
			}
			r.data = plain
		} else {
			frame := make([]byte, n+a.aead.Overhead())
			if _, err := io.ReadFull(a.file, nonce); err != nil {
				return 0, badArchive
			}
			if _, err := io.ReadFull(a.file, frame); err != nil {
				return 0, badArchive
			}
			plain, err := a.aead.Open(nil, nonce, frame, aad)
			if err != nil {
				return 0, badArchive
			}
			r.data = plain
		}
		if r.output != nil {
			if _, err := r.output.Write(r.data); err != nil {
				return 0, badArchive
			}
		}
		r.remaining -= int64(n)
		r.index++
	}
	n := copy(dst, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (r *objectReader) Close() error {
	if r.source != nil {
		var b [1]byte
		_, err := r.source.Read(b[:])
		if r.source.Close() != nil || err != io.EOF {
			return badArchive
		}
	}
	if r.remaining != 0 || len(r.data) != 0 {
		return badArchive
	}
	r.a.active = false
	return nil
}

// Finish never replaces an existing archive. A trailing byte invalidates
// replay, even if the preceding objects were individually authenticated.
func (a *Archive) Finish(until time.Time) error {
	if a.active || a.file == nil || a.total == 0 || !time.Now().Before(until) {
		return badArchive
	}
	if a.source == nil {
		var b [1]byte
		if _, err := a.file.Read(b[:]); err != io.EOF {
			return badArchive
		}
		if a.restore != nil {
			return a.restore.publish(until)
		}
		return nil
	}
	return a.publish(until)
}

func (a *archiveFile) publish(until time.Time) error {
	if a.file == nil {
		return badArchive
	}
	if err := a.file.Sync(); err != nil {
		return badArchive
	}
	err := a.file.Close()
	a.file = nil
	if err != nil || !time.Now().Before(until) || a.root.Link(a.temp, a.name) != nil {
		return badArchive
	}
	if a.root.Remove(a.temp) != nil {
		return badArchive
	}
	a.temp = ""
	dir, err := a.root.Open(".")
	if err != nil {
		return badArchive
	}
	defer dir.Close()
	return dir.Sync()
}

func (a *Archive) Close() error {
	var err error
	if a.restore != nil {
		err = a.restore.close()
	}
	if a.source != nil {
		err = errors.Join(err, a.source.Close())
	}
	return errors.Join(err, a.archiveFile.close())
}

func (a *archiveFile) close() error {
	var err error
	if a.file != nil {
		err = a.file.Close()
	}
	if a.root != nil {
		if a.temp != "" {
			err = errors.Join(err, a.root.Remove(a.temp))
		}
		err = errors.Join(err, a.root.Close())
	}
	if err != nil {
		return badArchive
	}
	return nil
}
