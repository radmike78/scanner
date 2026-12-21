package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/registry"
)

type registrySubscription struct {
	Issuer      string `json:"issuer"`
	Tenant      string `json:"tenant"`
	Registry    string `json:"registry"`
	Host        string `json:"host"`
	Repository  string `json:"repository"`
	Tag         string `json:"tag"`
	Connections string `json:"connections_sha256"`
}

type registryEventPolicy struct {
	Schema string               `json:"schema"`
	Scope  registrySubscription `json:"scope"`
	Key    string               `json:"ed25519"`
	Ledger string               `json:"ledger"`
}

type registryEvent struct {
	Schema  string               `json:"schema"`
	Scope   registrySubscription `json:"scope"`
	ID      string               `json:"id"`
	Issued  int64                `json:"issued"`
	Expires int64                `json:"expires"`
}

var (
	eventLabel   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
	invalidEvent = failure("registry event rejected")
	eventReplay  = failure("registry event already reserved or private ledger unavailable")
)

// One delivery may wake a normal metadata poll of a single operator-selected
// connection. A signed tag is never a source of images, grants or job inputs.
func (f registryEventFiles) consume(ctx context.Context, connections []byte, sources []registry.Connection) (registry.Connection, error) {
	var none registry.Connection
	raw, err := platform.Private(f.policy, 4096)
	var p registryEventPolicy
	if err != nil || json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil ||
		p.Schema != "krino.registry-subscription/v1" || !eventLabel.MatchString(p.Scope.Issuer) ||
		!eventLabel.MatchString(p.Scope.Tag) || p.Scope.Connections != fmt.Sprintf("%x", sha256.Sum256(connections)) ||
		!filepath.IsAbs(p.Ledger) || filepath.Clean(p.Ledger) != p.Ledger {
		return none, invalidEvent
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(p.Key)
	if err != nil || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) ||
		base64.RawURLEncoding.EncodeToString(key) != p.Key {
		return none, invalidEvent
	}
	// The caller checks manager membership, tenant and unique IDs for all
	// sources. Require an exact repository in a manual discovery profile.
	i := slices.IndexFunc(sources, func(c registry.Connection) bool {
		return c.ID == p.Scope.Registry && c.Tenant == p.Scope.Tenant && c.Host == p.Scope.Host &&
			!c.Catalog && slices.Contains(c.Repositories, p.Scope.Repository)
	})
	if i < 0 {
		return none, invalidEvent
	}
	body, err := platform.Private(f.event, 4096)
	if err != nil {
		return none, invalidEvent
	}
	sig, err := platform.Private(f.signature, ed25519.SignatureSize)
	var event registryEvent
	if err != nil || !ed25519.Verify(key, body, sig) || json.Unmarshal(body, &event, json.RejectUnknownMembers(true)) != nil ||
		event.Schema != "krino.tag-changed/v1" || event.Scope != p.Scope || !eventLabel.MatchString(event.ID) ||
		!event.current(time.Now().Unix()) || ctx.Err() != nil {
		return none, invalidEvent
	}
	if err := event.reserve(p.Ledger, body); err != nil {
		return none, eventReplay
	}
	if !event.current(time.Now().Unix()) || ctx.Err() != nil {
		return none, invalidEvent
	}
	return sources[i], nil
}

func (e registryEvent) current(now int64) bool {
	return e.Issued > 0 && e.Issued <= now && now < e.Expires && e.Expires-e.Issued <= 300
}

// Consume before polling, even if the connection is busy or discovery fails.
// Keep the same namespace across key or policy rotations. Never unlink a
// partial reservation after an uncertain write or a crash.
func (e registryEvent) reserve(path string, body []byte) error {
	root, err := fileguard.LocalRoot(path, true)
	if err != nil {
		return err
	}
	defer root.Close()
	id := sha256.Sum256([]byte(e.Scope.Tenant + "\x00" + e.Scope.Issuer + "\x00" + e.ID))
	f, err := root.OpenFile(fmt.Sprintf("event-%x", id), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%x\n", sha256.Sum256(body))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
