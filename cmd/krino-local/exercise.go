package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/radmike78/scanner/internal/apptrial"
	"github.com/radmike78/scanner/internal/console"
)

// No raw credentials, filesystem selectors or supplied project data cross
// this boundary. The worker has only a fixed menu of local exercises.
func exerciseRoute(socket string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		role, key := r.Header.Get("X-Local-Role"), r.Header.Get("X-Local-Key")
		if !console.LocalReviewer(role, key) {
			http.Error(w, "Evaluation login required", 403)
			return
		}
		var body []byte
		if r.Method == "POST" {
			var a apptrial.Action
			raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
			if e != nil || json.Unmarshal(raw, &a, json.RejectUnknownMembers(true)) != nil || !a.Allowed(role) {
				http.Error(w, "Invalid selection or role", 403)
				return
			}
			body, _ = json.Marshal(a)
		} else if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		ctx, stop := context.WithTimeout(r.Context(), 4*time.Second)
		defer stop()
		req, e := http.NewRequestWithContext(ctx, r.Method, "http://exercise/session", bytes.NewReader(body))
		if e != nil {
			w.WriteHeader(500)
			return
		}
		req.Header.Set("X-Role", role)
		req.Header.Set("X-Actor", fmt.Sprintf("%x", sha256.Sum256([]byte("exercise/"+key))))
		tr := http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}}
		res, e := tr.RoundTrip(req)
		if e != nil {
			http.Error(w, "No isolated trial worker connected. Start the optional exercise profile.", 503)
			return
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			http.Error(w, "Trial changed or approval expired. Refresh the exercise.", 409)
			return
		}
		raw, e := io.ReadAll(io.LimitReader(res.Body, 512<<10))
		var env apptrial.Envelope
		if e != nil || len(raw) >= 512<<10 || json.Unmarshal(raw, &env, json.RejectUnknownMembers(true)) != nil {
			http.Error(w, "Invalid trial response", 502)
			return
		}
		pin := apptrial.Fingerprint(env.Public)
		record, ok := apptrial.Verify(env, pin)
		if !ok {
			http.Error(w, "Invalid trial signature", 502)
			return
		}
		send(w, 200, map[string]any{"record": record, "evidence": env, "pin": pin})
	}
}
