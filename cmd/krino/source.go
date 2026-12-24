package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/depfix"
	"github.com/radmike78/scanner/pkg/github"
	"github.com/radmike78/scanner/pkg/integrate"
)

// A source repository is a connection like a cluster or a registry: an
// administrator sets it up once, with a token kept the way every other
// credential is. After that, library updates can be proposed to it as a
// pull request, from the command line or from the console, without anyone
// handling the token again.

// source is a connected repository: what the connection says, checked.
type source struct {
	name  string
	repo  github.Repo
	files []string
	base  string
	draft bool
	api   string
}

// sourceOf reads a connection's settings and refuses the ones that could
// not work or would send the token somewhere it should not go.
func sourceOf(in integrate.Integration) (source, error) {
	if in.Kind != integrate.KindGitHub {
		return source{}, fmt.Errorf("%s is not a source repository. One is added with krino integrate add github NAME", in.Name)
	}
	s := source{name: in.Name, base: strings.TrimSpace(in.Setting("base_branch"))}
	var err error
	if s.repo, err = github.ParseRepo(strings.TrimSpace(in.Setting("repository"))); err != nil {
		return source{}, errors.New("repository is the repository's owner and name, for example acme/shop")
	}
	for _, f := range strings.Split(in.Setting("files"), ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if strings.HasPrefix(f, "/") || strings.Contains(f, "..") || strings.ContainsAny(f, "\\?#%\n") {
			return source{}, fmt.Errorf("%q is not a path inside the repository", f)
		}
		if !depfix.Candidate(f) {
			return source{}, fmt.Errorf("%s is not a file Krino changes. It changes requirements files, package.json and pom.xml", f)
		}
		s.files = append(s.files, f)
	}
	if len(s.files) == 0 {
		return source{}, errors.New("files names at least one dependency file in the repository, for example requirements.txt")
	}
	if len(s.files) > 50 {
		return source{}, errors.New("at most 50 files can be named")
	}
	switch v := in.Setting("draft"); v {
	case "", "false":
	case "true":
		s.draft = true
	default:
		return source{}, errors.New("draft must be true or false")
	}
	if strings.ContainsAny(s.base, " \t\n~^:?*[\\") || strings.HasPrefix(s.base, "-") {
		return source{}, errors.New("base_branch is the name of a branch")
	}
	if in.Endpoint != "" {
		// The token is sent to this address, so it is one that keeps it
		// private.
		u, err := url.Parse(in.Endpoint)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return source{}, errors.New("the address is the API address of a GitHub Enterprise server, for example https://github.example.com/api/v3")
		}
		if u.Scheme != "https" && (u.Scheme != "http" || !loopbackHost(u.Hostname())) {
			return source{}, errors.New("the address starts with https://: the token is not sent over plain HTTP")
		}
		s.api = strings.TrimSuffix(in.Endpoint, "/")
	}
	return s, nil
}

// client is the GitHub client for the connection, with its token.
func (s source) client(in integrate.Integration) (*github.Client, error) {
	token, err := in.Secret("token")
	if err != nil {
		return nil, err
	}
	c, err := github.New(strings.TrimSpace(token), s.api)
	if err != nil {
		return nil, err
	}
	if c.HTTP, err = integrate.HTTPClient(in); err != nil {
		return nil, err
	}
	return c, nil
}

// sourceFor finds a connected repository by name.
func sourceFor(st integrate.Store, name string) (source, integrate.Integration, error) {
	in, err := st.Get(name)
	if err != nil {
		return source{}, in, fmt.Errorf("there is no source repository called %q. An administrator adds one with krino integrate add github", name)
	}
	s, err := sourceOf(in)
	return s, in, err
}

// checkSource proves the token can read what the connection names. It
// writes nothing to the repository: whether the token may open a pull
// request is only known when one is opened.
func checkSource(ctx context.Context, w io.Writer, st integrate.Store, in integrate.Integration) error {
	s, err := sourceOf(in)
	if err != nil {
		return err
	}
	c, err := s.client(in)
	if err != nil {
		return err
	}
	base, sha, err := c.Base(ctx, s.repo, s.base)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "✓ %s can be read; pull requests would be opened against %s\n", s.repo, base)
	missing := 0
	for _, f := range s.files {
		if _, err := c.GetFile(ctx, s.repo, f, sha); err != nil {
			missing++
			fmt.Fprintf(w, "✗ %s: %v\n", f, err)
			continue
		}
		fmt.Fprintf(w, "✓ %s is there\n", f)
	}
	fmt.Fprintln(w, "- Whether the token may open a pull request shows when the first one is opened. Krino writes nothing to check.")
	if missing > 0 {
		return fmt.Errorf("%d of the files named could not be read on %s", missing, base)
	}
	t := time.Now().UTC()
	in.Checked = &t
	return st.Put(in)
}

// librariesIn counts the libraries in a scan that have a published fix.
func librariesIn(dir string) int {
	b, err := bundle.Load(filepath.Join(dir, "bundle.json"))
	if err != nil {
		return 0
	}
	n := 0
	for _, w := range depfix.Choose(b.Findings, false) {
		// These arrive with Python itself, not from the application's
		// files, so there is nothing of theirs to change there.
		if w.Name != "pip" && w.Name != "setuptools" && w.Name != "wheel" {
			n++
		}
	}
	return n
}

// sources are the connected repositories, by name.
func (s *uiServer) sources() []string {
	names := []string{}
	all, err := integrationStore(s.opt.file).List()
	if err != nil {
		return names
	}
	for _, in := range all {
		if in.Kind == integrate.KindGitHub {
			names = append(names, in.Name)
		}
	}
	return names
}
