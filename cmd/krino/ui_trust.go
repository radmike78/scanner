package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
)

// The places where the console's safety rests on something a checker cannot
// see for itself are kept here, apart from the rest, so that they are
// reviewed together and change rarely.

// setSession gives the browser that opened the printed address the key, as
// a cookie scripts cannot read and other sites cannot cause to be sent.
func setSession(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: uiCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode} // #nosec G124 -- Loopback over plain HTTP by design: HttpOnly and SameSite=Strict are set, and Secure would stop some browsers sending it back at all.
	http.SetCookie(w, c)
}

// setSignedIn gives a browser the session of someone who has signed in.
// Scripts cannot read it. It is sent back only to this site, and on
// requests another site starts only when those are plain page loads, which
// change nothing here. Over HTTPS it is marked so it is never sent in the
// clear; it is unmarked only for a console reached on this machine itself.
func setSignedIn(w http.ResponseWriter, name, value string, secure bool) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode} // #nosec G124 -- Secure is set whenever the console is served over HTTPS, which is required for any address but this machine's own.
	http.SetCookie(w, c)
}

// setBinding leaves a short-lived value in the browser that begins a
// sign-in at the identity provider, so only that browser can finish it.
func setBinding(w http.ResponseWriter, name, value string, secure bool) {
	c := &http.Cookie{Name: name, Value: value, Path: "/auth/", MaxAge: 600, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode} // #nosec G124 -- Secure is set whenever the console is served over HTTPS, which is required for any address but this machine's own.
	http.SetCookie(w, c)
}

func clearCookie(w http.ResponseWriter, name, path string, secure bool) {
	c := &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode} // #nosec G124 -- Removes a cookie; Secure matches how it was set.
	http.SetCookie(w, c)
}

// serveTLS serves the console over HTTPS with the certificate it was given.
func serveTLS(srv *http.Server, ln net.Listener, cert, key string) error {
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return srv.ServeTLS(ln, cert, key)
}

// startPlaybook starts ansible-playbook on one playbook Krino wrote, in that
// playbook's own directory, and returns what it prints.
//
// This is the only place the console starts another program. The program is
// the ansible-playbook found on PATH when the console started. The playbook
// is named by Krino from the scan's plan, never by the page: only its base
// name is used, inside the directory Krino wrote it to. The variables are
// one JSON document, so nothing in them can be read as an option.
func startPlaybook(ctx context.Context, ansible, playbook, vars string, env []string) (*exec.Cmd, io.ReadCloser, error) {
	cmd := exec.CommandContext(ctx, ansible, "-e", vars, filepath.Base(playbook)) // #nosec G204 -- Program resolved at start, playbook written by Krino and named from the plan, variables passed as one JSON argument.
	cmd.Dir = filepath.Dir(playbook)
	cmd.Env = env
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return cmd, out, nil
}
