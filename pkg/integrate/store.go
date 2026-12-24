// Package integrate connects Krino to the platforms it scans: Kubernetes
// distributions, managed clouds, virtualisation platforms and registries.
//
// An integration is an endpoint, the non-secret settings needed to reach it,
// and references to its secrets. Secrets are never written into the
// integrations file: a reference names an environment variable or a file the
// operator controls, so the file can be reviewed, backed up and versioned
// without leaking anything, and rotating a credential needs no Krino change.
//
// Every platform connects with the method its vendor documents for
// non-interactive tools, and every integration can be checked: Krino asks the
// platform what it is allowed to do, reports anything missing for a scan, and
// reports anything it can do that a read-only scanner should not.
package integrate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
)

// Kind is the platform an integration connects to.
type Kind string

const (
	KindKubernetes Kind = "kubernetes" // any conformant cluster, by kubeconfig or token
	KindOpenShift  Kind = "openshift"
	KindRancher    Kind = "rancher"
	KindEKS        Kind = "eks"
	KindAKS        Kind = "aks"
	KindGKE        Kind = "gke"
	KindNutanix    Kind = "nutanix" // NKP by kubeconfig, NKE through Prism Central
	KindVSphere    Kind = "vsphere" // vSphere Kubernetes Service (Supervisor and workload clusters)
	KindRegistry   Kind = "registry"
	// KindModel is an AI model the customer already has, used only to
	// explain findings. It is never needed and never consulted for a decision.
	KindModel Kind = "model"
	// KindGitHub is a source repository where Krino may propose library
	// updates as pull requests. It never merges one.
	KindGitHub Kind = "github"
)

// Kinds lists every kind, for help text and validation.
var Kinds = []Kind{KindKubernetes, KindOpenShift, KindRancher, KindEKS, KindAKS, KindGKE, KindNutanix, KindVSphere, KindRegistry, KindModel, KindGitHub}

// Integration is one configured connection.
type Integration struct {
	Name     string            `json:"name"`
	Kind     Kind              `json:"kind"`
	Endpoint string            `json:"endpoint,omitempty"`
	Settings map[string]string `json:"settings,omitempty"`
	// Secrets maps a secret's role (token, password, client_secret, ...) to
	// a reference: env:NAME or file:/path. Never a value.
	Secrets map[string]string `json:"secrets,omitempty"`
	Added   time.Time         `json:"added"`
	// Checked is the last successful permission check, if any.
	Checked *time.Time `json:"checked,omitempty"`
}

// Setting returns a non-secret setting.
func (i Integration) Setting(k string) string { return i.Settings[k] }

// Store is the integrations file.
type Store struct {
	Path string
}

// DefaultPath is $XDG_CONFIG_HOME/krino/integrations.json.
func DefaultPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "krino", "integrations.json")
}

type file struct {
	Version      int           `json:"version"`
	Integrations []Integration `json:"integrations"`
}

// List returns every integration, sorted by name.
func (s Store) List() ([]Integration, error) {
	raw, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path, err)
	}
	sort.Slice(f.Integrations, func(i, j int) bool { return f.Integrations[i].Name < f.Integrations[j].Name })
	return f.Integrations, nil
}

// Get returns one integration by name.
func (s Store) Get(name string) (Integration, error) {
	all, err := s.List()
	if err != nil {
		return Integration{}, err
	}
	for _, i := range all {
		if i.Name == name {
			return i, nil
		}
	}
	return Integration{}, fmt.Errorf("no integration named %q (see krino integrate list)", name)
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Put adds or replaces an integration.
func (s Store) Put(in Integration) error {
	if !nameRE.MatchString(in.Name) {
		return fmt.Errorf("name %q: use lowercase letters, digits and dashes", in.Name)
	}
	if err := Validate(in); err != nil {
		return err
	}
	all, err := s.List()
	if err != nil {
		return err
	}
	out := all[:0]
	for _, i := range all {
		if i.Name != in.Name {
			out = append(out, i)
		}
	}
	out = append(out, in)
	return s.write(out)
}

const maxSecret = 1 << 20

// PutWithSecret validates the entire integration before accepting a credential.
// Rotation creates a new file. Administrators revoke and retire old credentials
// separately because other configurations can reference them.
func (s Store) PutWithSecret(in Integration, role string, reader io.Reader) error {
	if !nameRE.MatchString(in.Name) || specs[in.Kind].Secrets[role] == "" || in.Secrets[role] != "" {
		return errors.New("invalid name, unsupported or duplicate secret role")
	}
	in.Secrets = maps.Clone(in.Secrets)
	if in.Secrets == nil {
		in.Secrets = make(map[string]string)
	}
	in.Secrets[role] = "file:pending"
	if err := Validate(in); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxSecret+1))
	defer clear(raw)
	if err != nil || len(raw) > maxSecret || len(bytes.TrimSpace(raw)) == 0 || bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("expected a nonempty text credential up to 1 MiB")
	}
	parent, err := filepath.Abs(filepath.Dir(s.Path))
	if err != nil {
		return err
	}
	if err = os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return errors.New("use a direct configuration directory")
	}
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe configuration directory")
	}
	dir := filepath.Join(parent, "secrets")
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err = os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("expected a private secrets directory")
	}
	return publishPrivate(dir, "credential-*", bytes.TrimSpace(raw), func(path string) error {
		in.Secrets[role] = "file:" + path
		return s.Put(in)
	})
}

// publishPrivate never reopens a predictable staging path or truncates an
// existing credential. Roll back the new file if publication fails.
func publishPrivate(dir, pattern string, raw []byte, publish func(string) error) error {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = publish(f.Name())
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// Remove deletes an integration. Administrators revoke its credentials separately.
func (s Store) Remove(name string) error {
	all, err := s.List()
	if err != nil {
		return err
	}
	out := all[:0]
	found := false
	for _, i := range all {
		if i.Name == name {
			found = true
			continue
		}
		out = append(out, i)
	}
	if !found {
		return fmt.Errorf("no integration named %q", name)
	}
	return s.write(out)
}

func (s Store) write(all []Integration) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(file{Version: 1, Integrations: all}, "", "  ")
	if err != nil {
		return err
	}
	return publishPrivate(filepath.Dir(s.Path), ".integrations-*", raw, func(tmp string) error { return os.Rename(tmp, s.Path) })
}

// Validate checks an integration's shape: required settings for its kind,
// and that every secret is a reference rather than a value.
func Validate(in Integration) error {
	known := false
	for _, k := range Kinds {
		if in.Kind == k {
			known = true
		}
	}
	if !known {
		return fmt.Errorf("unknown kind %q", in.Kind)
	}
	for role := range specs[in.Kind].Secrets {
		if _, exists := in.Settings[role]; exists {
			return errors.New("supply credentials through a secret reference, never --set")
		}
	}
	for role, ref := range in.Secrets {
		if !strings.HasPrefix(ref, "env:") && !strings.HasPrefix(ref, "file:") {
			return fmt.Errorf("secret %q must be a reference (env:NAME or file:/path), never the value itself", role)
		}
	}
	spec, ok := specs[in.Kind]
	if !ok {
		return nil
	}
	for _, alt := range spec.Require {
		if !anyPresent(in, alt) {
			return fmt.Errorf("%s needs %s", in.Kind, strings.Join(alt, " or "))
		}
	}
	return nil
}

func anyPresent(in Integration, keys []string) bool {
	for _, k := range keys {
		switch {
		case k == "endpoint" && in.Endpoint != "":
			return true
		case in.Settings[k] != "":
			return true
		case in.Secrets[k] != "":
			return true
		}
	}
	return false
}

// Secret resolves a secret reference. A file reference must not be readable
// by other users: a credential in a world-readable file is already leaked,
// and using it would hide that.
func (i Integration) Secret(role string) (string, error) {
	ref, ok := i.Secrets[role]
	if !ok {
		return "", fmt.Errorf("%s: no %s configured", i.Name, role)
	}
	return ResolveSecret(ref)
}

// ResolveSecret reads one reference.
func ResolveSecret(ref string) (string, error) {
	switch {
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		v, ok := os.LookupEnv(name)
		if !ok || v == "" {
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		return v, nil
	case strings.HasPrefix(ref, "file:"):
		p, err := filepath.Abs(strings.TrimPrefix(ref, "file:"))
		if err != nil {
			return "", err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%s is readable by other users (mode %o); restrict it with chmod 600", p, fi.Mode().Perm())
		}
		b, err := privatefile.Read(p, maxSecret)
		defer clear(b)
		if err != nil || len(bytes.TrimSpace(b)) == 0 || bytes.IndexByte(b, 0) >= 0 {
			return "", errors.New("invalid or unavailable private credential file")
		}
		return string(bytes.TrimSpace(b)), nil
	}
	return "", errors.New("a secret reference must start with env: or file:")
}
