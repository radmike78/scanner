package console

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"

	"github.com/radmike78/scanner/internal/fileguard"
)

var errArchive = errors.New("backup failed validation or destination is unavailable")

const backupVersion = "krino.review-backup/v1"

// Archive works offline while holding the same exclusive lock as Serve.
// It never takes a tenant, path or encryption key from a web request.
func Archive(configPath, tenantID, operation, archivePath, keyPath, expected string) (int, error) {
	if operation == "restore" && !keyPattern.MatchString(expected) || operation == "backup" && expected != "" {
		return 0, errArchive
	}
	if !idPattern.MatchString(tenantID) || !filepath.IsAbs(archivePath) || !filepath.IsAbs(keyPath) {
		return 0, errArchive
	}
	c, err := readConfig(configPath)
	if err != nil {
		return 0, err
	}
	lock, err := lockState(c.State)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	target := ""
	if operation == "check" || operation == "restore" {
		target = tenantID
	}
	var anchor *Checkpoint
	for _, t := range c.Tenants {
		if t.ID == tenantID {
			anchor = t.Checkpoint
		}
	}
	server, err := configureState(c, target)
	if err != nil {
		return 0, err
	}
	var ws *workspace
	for _, p := range server.Handler.(*service).users {
		if p.ws.id == tenantID {
			ws = p.ws
			break
		}
	}
	if ws == nil {
		return 0, errArchive
	}
	key, err := privateFile(keyPath, 32)
	if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return 0, errArchive
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, errArchive
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return 0, errArchive
	}
	binding := []byte(backupVersion + "\x00" + ws.id + "\x00" + ws.portfolio.Digest)
	switch operation {
	case "backup":
		if len(ws.events) == 0 {
			return 0, errArchive
		}
		raw, err := json.Marshal(ledger{"krino.review-log/v1", ws.id, ws.portfolio.Digest, ws.events})
		if err != nil || publish(archivePath, aead.Seal(nil, nil, raw, binding)) != nil { // #nosec G407 -- NewGCMWithRandomNonce requires nil and prepends a fresh nonce. TestArchive.
			return 0, errArchive
		}
		return len(ws.events), nil
	case "check", "restore":
		sealed, err := privateFile(archivePath, (8<<20)+int64(aead.Overhead()))
		if err != nil {
			return 0, errArchive
		}
		if expected != "" && hashHex(sealed) != expected {
			return 0, errArchive
		}
		raw, err := aead.Open(nil, nil, sealed, binding)
		if err != nil {
			return 0, errArchive
		}
		// Replay into an isolated projection. Never append to current state.
		restored := &workspace{id: ws.id, portfolio: ws.portfolio}
		restored.initProjection()
		if restored.replay(raw) != nil || !restored.matches(anchor) {
			return 0, errArchive
		}
		if operation == "restore" {
			if len(ws.events) != 0 || publish(ws.path, raw) != nil {
				return 0, errArchive
			}
		}
		return len(restored.events), nil
	}
	return 0, errArchive
}

func publish(path string, data []byte) error {
	dir, err := fileguard.Directory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	tmp, err := os.CreateTemp(dir.Name(), ".restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Link(tmp.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

// Preflight loads the upgrade candidate's configuration, evidence and all active
// review histories under the service lock. Nothing is served or rewritten.
func Preflight(path string) error {
	c, err := readConfig(path)
	if err != nil {
		return err
	}
	lock, err := lockState(c.State)
	if err != nil {
		return err
	}
	defer lock.Close()
	_, err = configure(c)
	return err
}
