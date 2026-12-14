package platform

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

const auditSchema = "krino.audit/v1"
const maxAuditBytes = 1 << 30

// Anchor is retained separately under independent custody. It contains no
// database credentials, review text or original scanner data.
type Anchor struct {
	Schema string `json:"schema"`
	Tenant string `json:"tenant"`
	Count  int64  `json:"events"`
	Last   int64  `json:"last_sequence"`
	SHA256 string `json:"sha256"`
}

type auditEvent struct {
	Sequence int64     `json:"seq"`
	At       time.Time `json:"occurred"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Job      *string   `json:"job"`
}

func ReadAnchor(path string) (Anchor, error) {
	raw, err := Private(path, 2048)
	var a Anchor
	if err != nil || json.Unmarshal(raw, &a, json.RejectUnknownMembers(true)) != nil || a.Schema != auditSchema || a.Tenant == "" || a.Count < 1 || a.Last < a.Count || len(a.SHA256) != 64 {
		return Anchor{}, invalid
	}
	return a, nil
}

// AuditArchive reads all pages from one database snapshot. Run after draining
// writers so that older transactions cannot commit below a retained sequence.
func (s *Store) AuditArchive(ctx context.Context, path string, prior *Anchor) (Anchor, error) {
	var zero Anchor
	if !filepath.IsAbs(path) {
		return zero, invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	a := Anchor{Schema: auditSchema}
	var kind string
	var v int
	if err = tx.QueryRowContext(ctx, "SELECT * FROM krino.ready()").Scan(&a.Tenant, &kind, &v); err != nil || kind != "manager" || v != version || prior != nil && (prior.Tenant != a.Tenant || prior.Count < 1) {
		return zero, invalid
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".krino-audit-*")
	if err != nil {
		return zero, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	hash := sha256.New()
	out := bufio.NewWriter(io.MultiWriter(file, hash))
	if _, err = fmt.Fprintf(out, "%s %s\n", auditSchema, a.Tenant); err != nil {
		return zero, err
	}
	var written int64
	for {
		rows, err := tx.QueryContext(ctx, "SELECT * FROM krino.events($1)", a.Last)
		if err != nil {
			return zero, err
		}
		start := a.Count
		for rows.Next() {
			var raw []byte
			var event auditEvent
			if err := rows.Scan(&raw); err != nil {
				return zero, err
			}
			if len(raw) > 4096 || json.Unmarshal(raw, &event, json.RejectUnknownMembers(true)) != nil || event.Sequence <= a.Last || event.At.IsZero() || event.Actor == "" || event.Action == "" {
				return zero, corrupt
			}
			line, err := json.Marshal(event)
			if err != nil {
				return zero, err
			}
			written += int64(len(line) + 1)
			if written > maxAuditBytes-128 {
				return zero, invalid
			}
			if _, err = out.Write(append(line, '\n')); err != nil {
				return zero, err
			}
			a.Count++
			a.Last = event.Sequence
			if prior != nil && a.Count == prior.Count {
				if err = out.Flush(); err != nil {
					return zero, err
				}
				a.SHA256 = fmt.Sprintf("%x", hash.Sum(nil))
				if a != *prior {
					return zero, corrupt
				}
			}
		}
		if err = errors.Join(rows.Err(), rows.Close()); err != nil {
			return zero, err
		}
		if a.Count-start < 256 {
			break
		}
	}
	if a.Count == 0 || prior != nil && a.Count < prior.Count {
		return zero, corrupt
	}
	if err = tx.Commit(); err != nil {
		return zero, err
	}
	if err = out.Flush(); err != nil {
		return zero, err
	}
	a.SHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	if err = file.Sync(); err != nil {
		return zero, err
	}
	if err = file.Close(); err != nil {
		return zero, err
	}
	if err = os.Link(file.Name(), path); err != nil {
		return zero, err
	}
	d, err := fileguard.Directory(dir)
	if err != nil {
		return zero, err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return zero, err
	}
	return a, nil
}

// VerifyAudit checks the entire retained archive without a database login.
func VerifyAudit(path string, a Anchor) error {
	st, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > maxAuditBytes {
		return invalid
	}
	file, err := fileguard.Open(path, maxAuditBytes, true)
	if err != nil {
		return err
	}
	defer file.Close()
	got, err := file.Stat()
	if err != nil || !os.SameFile(st, got) || got.Mode().Perm()&0077 != 0 {
		return invalid
	}
	return checkArchive(file, a)
}

func checkArchive(source io.Reader, a Anchor) error {
	if a.Schema != auditSchema || a.Count < 1 || a.Last < a.Count || a.Tenant == "" {
		return corrupt
	}
	h := sha256.New()
	limit := &io.LimitedReader{R: source, N: maxAuditBytes + 1}
	in := bufio.NewScanner(io.TeeReader(limit, h))
	if !in.Scan() || in.Text() != auditSchema+" "+a.Tenant {
		return corrupt
	}
	var count, last int64
	for in.Scan() {
		var event auditEvent
		if len(in.Bytes()) > 4096 || json.Unmarshal(in.Bytes(), &event, json.RejectUnknownMembers(true)) != nil || event.Sequence <= last || event.Actor == "" || event.Action == "" || event.At.IsZero() {
			return corrupt
		}
		count++
		last = event.Sequence
	}
	if limit.N == 0 || in.Err() != nil || count != a.Count || last != a.Last || a.SHA256 != fmt.Sprintf("%x", h.Sum(nil)) {
		return corrupt
	}
	return nil
}
