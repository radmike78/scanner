// Package platform is the optional PostgreSQL-backed control plane for saved
// assessment work. Standalone Krino does not import this package.
package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"
)

//go:embed migrations/*.sql
var ddl embed.FS

const version = 4

var invalid = errors.New("invalid platform configuration or database identity")
var principal = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)

type Config struct {
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Database string `json:"database"`
	User     string `json:"user"`
	CA       string `json:"ca,omitempty"`
	Password string `json:"password_file,omitempty"`
}
type Store struct{ db *sql.DB }

func Private(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, invalid
	}
	f, err := os.Lstat(path)
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || f.Size() > limit {
		return nil, invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !os.SameFile(f, st) || st.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, invalid
	}
	return b, nil
}

func Open(ctx context.Context, path string) (*Store, error) {
	raw, err := Private(path, 8192)
	var c Config
	if err != nil || json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil {
		return nil, invalid
	}
	return connect(ctx, c)
}

func connect(ctx context.Context, c Config) (*Store, error) {
	if !principal.MatchString(c.User) || !principal.MatchString(c.Database) || c.Port == 0 {
		return nil, invalid
	}
	cfg := pq.Config{Host: c.Host, User: c.User, Database: c.Database, Port: c.Port, Passfile: filepath.Join(os.DevNull, "disabled"), ConnectTimeout: 5 * time.Second,
		ApplicationName: "krino-platform", ClientEncoding: "UTF8", Datestyle: "ISO, MDY",
		Runtime: map[string]string{"statement_timeout": "15000", "lock_timeout": "3000", "idle_in_transaction_session_timeout": "20000", "search_path": "pg_catalog", "timezone": "UTC"}}
	if filepath.IsAbs(c.Host) {
		st, err := os.Lstat(c.Host)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || c.Password != "" || c.CA != "" {
			return nil, invalid
		}
		cfg.SSLMode = pq.SSLModeDisable // private local Unix socket with peer authentication only
	} else {
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`).MatchString(c.Host) || !filepath.IsAbs(c.CA) {
			return nil, invalid
		}
		secret, err := Private(c.Password, 4096)
		if err != nil {
			return nil, invalid
		}
		cfg.Password = strings.TrimSuffix(string(secret), "\n")
		if cfg.Password == "" || strings.ContainsAny(cfg.Password, "\r\n\x00") {
			return nil, invalid
		}
		cfg.SSLRootCert = c.CA
		cfg.SSLMode = pq.SSLModeVerifyFull
		cfg.SSLSNI = true
		cfg.SSLMinProtocolVersion = "TLSv1.2"
	}
	connector, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return nil, invalid
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(10 * time.Minute)
	var safe bool
	err = db.QueryRowContext(ctx, `select current_setting('server_version_num')::int>=150000 and session_user=current_user
 and not (rolsuper or rolbypassrls or rolcreaterole or rolcreatedb or rolreplication) from pg_roles where rolname=session_user`).Scan(&safe)
	if err != nil || !safe {
		db.Close()
		return nil, invalid
	}
	return &Store{db}, nil
}
func (s *Store) Close() error { return s.db.Close() }

// Migrate rejects altered or skipped versions before applying pending changes.
// DDL, ACL changes and version records commit under one database lock.
func (s *Store) Migrate(ctx context.Context) error {
	return s.migrate(ctx, version)
}

func (s *Store) migrate(ctx context.Context, target int) error {
	if target < 1 || target > version {
		return invalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(118011,1);
 CREATE SCHEMA IF NOT EXISTS krino;
 REVOKE ALL ON SCHEMA krino FROM PUBLIC;
 CREATE TABLE IF NOT EXISTS krino.migrations(v int PRIMARY KEY,checksum bytea NOT NULL,installed timestamptz DEFAULT clock_timestamp());`)
	if err != nil {
		return err
	}
	var n, latest int
	if err = tx.QueryRowContext(ctx, "SELECT count(*),coalesce(max(v),0) FROM krino.migrations").Scan(&n, &latest); err != nil {
		return err
	}
	if n != latest || latest > target {
		return invalid
	}
	for i := 1; i <= target; i++ {
		raw, err := ddl.ReadFile(fmt.Sprintf("migrations/%03d.sql", i))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		if i <= latest {
			var have []byte
			if err = tx.QueryRowContext(ctx, "SELECT checksum FROM krino.migrations WHERE v=$1", i).Scan(&have); err != nil || !bytes.Equal(have, sum[:]) {
				return invalid
			}
			continue
		}
		if _, err = tx.ExecContext(ctx, string(raw)); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO krino.migrations(v,checksum) VALUES($1,$2)", i, sum[:]); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `REVOKE ALL ON ALL FUNCTIONS IN SCHEMA krino FROM PUBLIC; REVOKE ALL ON ALL TABLES IN SCHEMA krino FROM PUBLIC`); err != nil {
		return err
	}
	return tx.Commit()
}

// Enroll binds one existing unprivileged PostgreSQL login permanently to one
// tenant. Role creation, rotation and revocation belong to the database admin.
func (s *Store) Enroll(ctx context.Context, login, tenant, kind string) error {
	if !principal.MatchString(login) || strings.HasPrefix(login, "pg_") {
		return invalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `INSERT INTO krino.members(login,tenant,kind)
 SELECT rolname,$2,$3 FROM pg_roles WHERE rolname=$1 AND rolname<>session_user AND rolcanlogin
 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
 AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=pg_roles.oid)`, login, tenant, kind)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return invalid
	}
	role := pq.QuoteIdentifier(login)
	if _, err = tx.ExecContext(ctx, "GRANT USAGE ON SCHEMA krino TO "+role+"; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA krino TO "+role); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Ready(ctx context.Context) (string, string, error) {
	var tenant, kind string
	var v int
	err := s.db.QueryRowContext(ctx, "SELECT * FROM krino.ready()").Scan(&tenant, &kind, &v)
	if err != nil || v != version {
		return "", "", invalid
	}
	return tenant, kind, nil
}
