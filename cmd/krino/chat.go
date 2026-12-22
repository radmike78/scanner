package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/model"
)

// The chat is Krino serving its own report to the person who ran it, with
// one extra thing the page can do: send a question to the model that person
// connected. Krino's explanations are the page. The model is an option.
//
// It listens on this machine only. The page carries a token made for this
// run, and a question is answered only when it carries that token and was
// sent to this address, so another program, another user on the machine or
// another website cannot spend the model's credit or read the report
// through it.

const (
	chatQuestions = 500 // questions one run will forward
	chatAtOnce    = 2   // questions in flight together
	chatBody      = 256 << 10
	chatTimeout   = 5 * time.Minute
)

type chatServer struct {
	rep       *plain.Report
	client    model.Client
	sendNames bool
	token     string
	hosts     map[string]bool
	origins   map[string]bool
	page      []byte
	slots     chan struct{}
	asked     atomic.Int64
	log       io.Writer
}

// chatListen opens the address the chat is served on, refusing anything
// that is not this machine.
func chatListen(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("--chat-addr %q is not host:port", addr)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("the chat is served on this machine only (127.0.0.1). To use it from another machine, open an SSH tunnel to this one")
	}
	return net.Listen("tcp", addr)
}

func newChatServer(rep *plain.Report, client model.Client, sendNames bool, ln net.Listener, log io.Writer) (*chatServer, string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	s := &chatServer{rep: rep, client: client, sendNames: sendNames, token: hex.EncodeToString(raw),
		hosts: map[string]bool{}, origins: map[string]bool{}, slots: make(chan struct{}, chatAtOnce), log: log}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return nil, "", err
	}
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
		s.hosts[h+":"+port] = true
		s.origins["http://"+h+":"+port] = true
	}
	var page bytes.Buffer
	if err := plain.WriteChatHTML(&page, rep, 10, &plain.Chat{Token: s.token, Description: client.Describe(), NamesSent: sendNames}); err != nil {
		return nil, "", err
	}
	s.page = page.Bytes()
	host, _, _ := net.SplitHostPort(ln.Addr().String())
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	return s, "http://" + host + ":" + port + "/?t=" + s.token, nil
}

func (s *chatServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.servePage)
	mux.HandleFunc("/ask", s.serveAsk)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		// A page on another site can make a browser send requests here
		// under a name it controls. Only this address is answered.
		if !s.hosts[r.Host] {
			http.Error(w, "not served under this name", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *chatServer) allowed(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *chatServer) servePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	if !s.allowed(r.URL.Query().Get("t")) {
		http.Error(w, "Open the full address Krino printed, including the part after ?t=", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(s.page)
}

func (s *chatServer) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *chatServer) refuse(w http.ResponseWriter, status int, why string) {
	s.reply(w, status, map[string]string{"error": why})
}

func (s *chatServer) serveAsk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.refuse(w, http.StatusMethodNotAllowed, "questions are sent with POST")
		return
	}
	if !s.allowed(r.Header.Get("X-Krino-Token")) {
		s.refuse(w, http.StatusForbidden, "This page is from an earlier run of Krino. Open the address the current run printed.")
		return
	}
	if o := r.Header.Get("Origin"); o != "" && !s.origins[o] {
		s.refuse(w, http.StatusForbidden, "questions are accepted from Krino's own page only")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		s.refuse(w, http.StatusUnsupportedMediaType, "questions are sent as JSON")
		return
	}
	var in struct {
		ID       string           `json:"id"`
		Question string           `json:"question"`
		Earlier  []plain.Exchange `json:"earlier"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, chatBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		s.refuse(w, http.StatusBadRequest, "Krino could not read the question.")
		return
	}
	if n := s.asked.Add(1); n > chatQuestions {
		s.refuse(w, http.StatusTooManyRequests, fmt.Sprintf("This run has forwarded its limit of %d questions. Start Krino again to keep asking.", chatQuestions))
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.asked.Add(-1)
		s.refuse(w, http.StatusTooManyRequests, "Your model is still answering other questions. Wait for one to finish.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), chatTimeout)
	defer cancel()
	started := time.Now()
	about := in.ID
	if about == "" {
		about = "the report"
	}
	ans, err := plain.Ask(ctx, s.rep, s.client, plain.Question{ID: in.ID, Text: in.Question, Earlier: in.Earlier}, s.sendNames)
	took := time.Since(started).Round(100 * time.Millisecond)
	// The log says that a question was asked and how it went. It never
	// records the question or the answer.
	switch why, discarded := plain.Discarded(err); {
	case err == nil:
		fmt.Fprintf(s.log, "question about %s: answered in %s\n", about, took)
		s.reply(w, http.StatusOK, ans)
	case errors.Is(err, plain.ErrNotInReport):
		s.refuse(w, http.StatusNotFound, "That vulnerability is not in this report.")
	case errors.Is(err, model.ErrDeclined):
		fmt.Fprintf(s.log, "question about %s: the model declined\n", about)
		s.refuse(w, http.StatusOK, "Your model declined to answer that. Models sometimes refuse questions about how attacks work. Krino's explanation above is unaffected; try asking in a different way.")
	case discarded:
		fmt.Fprintf(s.log, "question about %s: answer not shown (%s)\n", about, why)
		s.refuse(w, http.StatusOK, "Krino did not show your model's answer because "+why+". Try asking again.")
	case strings.Contains(err.Error(), "question") || strings.Contains(err.Error(), "conversation"):
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
	default:
		fmt.Fprintf(s.log, "question about %s: failed after %s: %v\n", about, took, err)
		s.refuse(w, http.StatusOK, "Your model could not be asked: "+err.Error()+".")
	}
}

func upperInitial(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// serveChatOn serves the report with the chat until ctx ends.
func serveChatOn(ctx context.Context, ln net.Listener, rep *plain.Report, client model.Client, sendNames bool, log io.Writer) error {
	s, url, err := newChatServer(rep, client, sendNames, ln, log)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: chatTimeout + 30*time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	d := client.Describe()
	fmt.Fprintf(log, "\nThe report is open for questions to your AI model, on this machine only:\n\n  %s\n\n", url)
	fmt.Fprintf(log, "Nothing is sent to %s (%s) until you ask a question in the page.\nPress Ctrl+C to stop.\n\n", d.Model, d.Host)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(stop)
		n := s.asked.Load()
		if n > chatQuestions {
			n = chatQuestions
		}
		fmt.Fprintf(log, "\nstopped. %d question(s) were forwarded to your model.\n", n)
		return nil
	}
}
