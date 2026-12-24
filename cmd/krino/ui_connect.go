package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/integrate"
)

// Connections are the clusters and registries Krino can scan as a whole.
// An administrator adds them here, as with krino integrate add.
//
// The page offers less than the command line on purpose. Someone signed in
// to a web page should not be able to point Krino at a file on the machine
// it runs on, or have it run a program: so a credential is typed in and
// kept by Krino, rather than named by path, and the settings that name a
// local file or run a helper are left to whoever runs Krino itself.

// uiNoSetting are the settings not offered in the browser.
var uiNoSetting = map[string]bool{
	"kubeconfig": true, "context": true, // a file on the machine Krino runs on
	"allow_exec":     true, // runs a program named by that file
	"allow_insecure": true, "allow_http": true,
	"ca_file": true, // given as the certificate itself instead
}

const uiSecretMax = 64 << 10

var (
	uiConnName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// uiFlagNote is a remark about command-line options in a setting's
	// description, which means nothing on a page.
	uiFlagNote = regexp.MustCompile(`\s*\([^()]*--[^()]*\)`)
)

func (s *uiServer) connectable(k integrate.Kind) bool {
	if k == integrate.KindModel {
		return false
	}
	for _, x := range integrate.Kinds {
		if x == k {
			return true
		}
	}
	return false
}

func (s *uiServer) connections(w http.ResponseWriter, _ *http.Request) {
	type kind struct {
		integrate.KindInfo
		// CA says a certificate authority can be given for this kind.
		CA bool `json:"ca"`
	}
	type conn struct {
		Name    string     `json:"name"`
		Kind    string     `json:"kind"`
		Where   string     `json:"where"`
		Holds   []string   `json:"holds"`
		Added   time.Time  `json:"added"`
		Checked *time.Time `json:"checked,omitempty"`
	}
	out := struct {
		Connections []conn `json:"connections"`
		Kinds       []kind `json:"kinds"`
	}{Connections: []conn{}}
	for _, k := range integrate.Kinds {
		if !s.connectable(k) {
			continue
		}
		info, ca := integrate.Describe(k), false
		var offered []integrate.Field
		for _, f := range info.Settings {
			ca = ca || f.Name == "ca_file"
			if !uiNoSetting[f.Name] {
				f.Meaning = uiFlagNote.ReplaceAllString(f.Meaning, "")
				offered = append(offered, f)
			}
		}
		info.Settings = offered
		for i, f := range info.Secrets {
			info.Secrets[i].Meaning = uiFlagNote.ReplaceAllString(f.Meaning, "")
		}
		// What is needed is said in terms of what the page offers.
		var require [][]string
		for _, group := range info.Require {
			var can []string
			for _, name := range group {
				if !uiNoSetting[name] {
					can = append(can, name)
				}
			}
			require = append(require, can)
		}
		info.Require = require
		out.Kinds = append(out.Kinds, kind{info, ca})
	}
	all, err := integrationStore(s.opt.file).List()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "The connections could not be read.")
		return
	}
	for _, in := range all {
		if !s.connectable(in.Kind) {
			continue
		}
		c := conn{Name: in.Name, Kind: string(in.Kind), Where: in.Endpoint, Holds: []string{}, Added: in.Added, Checked: in.Checked}
		if in.Kind == integrate.KindGitHub {
			c.Where = in.Setting("repository")
		}
		if c.Where == "" {
			c.Where = describeTarget(in)
		}
		for role := range in.Secrets {
			c.Holds = append(c.Holds, role)
		}
		sort.Strings(c.Holds)
		out.Connections = append(out.Connections, c)
	}
	s.reply(w, http.StatusOK, out)
}

func plainText(v string, limit int) bool {
	return v != "" && len(v) <= limit && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (s *uiServer) connect(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind     string            `json:"kind"`
		Name     string            `json:"name"`
		Endpoint string            `json:"endpoint"`
		Settings map[string]string `json:"settings"`
		Secrets  map[string]string `json:"secrets"`
		CA       string            `json:"ca"`
	}
	dec := http.MaxBytesReader(w, r.Body, 4*uiSecretMax)
	if err := decodeStrict(dec, &in); err != nil {
		s.refuse(w, http.StatusBadRequest, "Krino could not read that request.")
		return
	}
	bad := func(why string) {
		s.note(r, "connected", in.Kind+" "+in.Name, "failed", why)
		s.refuse(w, http.StatusBadRequest, why)
	}
	kind := integrate.Kind(in.Kind)
	if !s.connectable(kind) {
		bad("Choose what kind of cluster or registry this is.")
		return
	}
	info := integrate.Describe(kind)
	known := func(fields []integrate.Field, name string) bool {
		for _, f := range fields {
			if f.Name == name {
				return true
			}
		}
		return false
	}
	it := integrate.Integration{Name: strings.TrimSpace(in.Name), Kind: kind, Endpoint: strings.TrimSpace(in.Endpoint), Settings: map[string]string{}, Added: time.Now().UTC()}
	if it.Endpoint != "" && (!plainText(it.Endpoint, 2000) || strings.ContainsAny(it.Endpoint, " \t")) {
		bad("The address is not one Krino can use.")
		return
	}
	for k, v := range in.Settings {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if uiNoSetting[k] || !known(info.Settings, k) || !plainText(v, 2000) {
			bad(fmt.Sprintf("The setting %q cannot be given here. Settings that name a file on the machine Krino runs on are set there, with krino integrate add.", k))
			return
		}
		it.Settings[k] = v
	}
	var roles []string
	for role, v := range in.Secrets {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if !known(info.Secrets, role) || len(v) > uiSecretMax {
			bad(fmt.Sprintf("%q is not a credential this kind of connection takes.", role))
			return
		}
		roles = append(roles, role)
	}
	sort.Strings(roles)
	if kind == integrate.KindGitHub {
		if _, err := sourceOf(it); err != nil {
			bad(upperInitial(err.Error()) + ".")
			return
		}
	}

	s.connecting.Lock()
	defer s.connecting.Unlock()
	st := integrationStore(s.opt.file)
	if _, err := st.Get(it.Name); err == nil {
		bad(fmt.Sprintf("There is already a connection called %q. Remove it first to replace it.", it.Name))
		return
	}
	if strings.TrimSpace(in.CA) != "" {
		path, err := s.keepCA(st, it.Name, in.CA, known(integrate.Describe(kind).Settings, "ca_file"))
		if err != nil {
			bad(upperInitial(err.Error()) + ".")
			return
		}
		it.Settings["ca_file"] = path
	}
	// Nothing about a connection changes unrecorded. What is recorded
	// names the connection and never a credential.
	if !s.note(r, "connected", in.Kind+" "+it.Name, "ok", it.Endpoint) {
		s.refuse(w, http.StatusInternalServerError, "Krino could not write its record of who did what, so it changed nothing.")
		return
	}
	if err := s.putConnection(st, it, roles, in.Secrets); err != nil {
		_ = st.Remove(it.Name)
		bad(upperInitial(err.Error()) + ".")
		return
	}
	s.reply(w, http.StatusOK, map[string]string{"name": it.Name})
}

func decodeStrict(r io.Reader, into any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

// putConnection saves a connection and the credentials typed for it. Each
// credential goes into its own file that only the account Krino runs as can
// read, and the connection records where; the store takes one at a time, so
// the others hold their place until their turn.
func (s *uiServer) putConnection(st integrate.Store, it integrate.Integration, roles []string, values map[string]string) error {
	if len(roles) == 0 {
		return st.Put(it)
	}
	for i, role := range roles {
		if i == 0 {
			it.Secrets = map[string]string{}
			for _, later := range roles[1:] {
				it.Secrets[later] = "file:pending"
			}
		} else {
			saved, err := st.Get(it.Name)
			if err != nil {
				return err
			}
			it = saved
			delete(it.Secrets, role)
		}
		if err := st.PutWithSecret(it, role, strings.NewReader(values[role])); err != nil {
			return err
		}
	}
	return nil
}

// keepCA saves a certificate authority given for a connection, after
// checking that it is one, and returns where it was kept.
func (s *uiServer) keepCA(st integrate.Store, name, text string, takes bool) (string, error) {
	if !takes {
		return "", errors.New("this kind of connection does not take a certificate authority")
	}
	if len(text) > uiSecretMax {
		return "", errors.New("that is too large to be a certificate authority")
	}
	rest, n := []byte(text), 0
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return "", errors.New("the certificate authority is one or more certificates in PEM form, and nothing else: not a key")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", errors.New("the certificate authority could not be read as a certificate")
		}
		n++
	}
	if n == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", errors.New("the certificate authority is pasted in PEM form: the lines from BEGIN CERTIFICATE to END CERTIFICATE")
	}
	if !uiConnName.MatchString(name) {
		return "", errors.New("a connection's name uses lowercase letters, digits and dashes")
	}
	dir, err := filepath.Abs(filepath.Dir(st.Path))
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "ca-"+name+".pem")
	return path, fileguard.Replace(path, func(w io.Writer) error { _, err := w.Write([]byte(strings.TrimSpace(text) + "\n")); return err })
}

func (s *uiServer) checkConnection(w http.ResponseWriter, r *http.Request) {
	st := integrationStore(s.opt.file)
	in, err := st.Get(r.PathValue("name"))
	if err != nil || !s.connectable(in.Kind) {
		s.refuse(w, http.StatusNotFound, "That connection is not here.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	var b bytes.Buffer
	err = checkIntegration(ctx, &b, st, in, false)
	out := map[string]any{"ok": err == nil, "lines": strings.Split(strings.TrimRight(b.String(), "\n"), "\n")}
	outcome := "ok"
	if err != nil {
		outcome = "failed"
		out["error"] = upperInitial(err.Error())
	}
	s.note(r, "checked a connection", string(in.Kind)+" "+in.Name, outcome, "")
	s.reply(w, http.StatusOK, out)
}

func (s *uiServer) disconnect(w http.ResponseWriter, r *http.Request) {
	s.connecting.Lock()
	defer s.connecting.Unlock()
	st := integrationStore(s.opt.file)
	in, err := st.Get(r.PathValue("name"))
	if err != nil || !s.connectable(in.Kind) {
		s.refuse(w, http.StatusNotFound, "That connection is not here.")
		return
	}
	if !s.note(r, "removed a connection", string(in.Kind)+" "+in.Name, "ok", "") {
		s.refuse(w, http.StatusInternalServerError, "Krino could not write its record of who did what, so it changed nothing.")
		return
	}
	if err := st.Remove(in.Name); err != nil {
		s.refuse(w, http.StatusInternalServerError, upperInitial(err.Error())+".")
		return
	}
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}
