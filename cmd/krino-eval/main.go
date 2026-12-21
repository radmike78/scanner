// Command krino-eval serves a read-only example and authenticates local
// workspace requests. The browser container never mounts PostgreSQL.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/pkg/report"
)

const instanceFile = "/run/evaluation/session/instance"
const reviewerFile = "/run/evaluation/session/reviewer"
const tokenFile = "/run/evaluation/session/key"

//go:embed login.html
var login string

//go:embed login.css
var loginCSS string

type page struct {
	kind string
	body []byte
}

func dashboard(raw []byte, port, key, reviewer string, workspace *http.Transport) (http.Handler, error) {
	return dashboardSession(raw, port, key, reviewer, workspace, rand.Text())
}

func dashboardSession(raw []byte, port, key, reviewer string, workspace *http.Transport, session string) (http.Handler, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 || strconv.Itoa(n) != port || len(key) != 64 || len(reviewer) != 64 || key == reviewer {
		return nil, errors.New("invalid settings")
	}
	p, err := report.ReadPortfolio(bytes.NewReader(raw), false, "")
	if err != nil {
		return nil, err
	}
	var html bytes.Buffer
	if err = console.Render(&html, p, console.Session{Evaluation: true, Sample: raw}); err != nil {
		return nil, err
	}
	pages := map[string]page{"/": {"text/html; charset=utf-8", html.Bytes()}, "/sample.json": {"application/json", raw}}
	for ext, kind := range map[string]string{"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "csv": "text/csv", "json": "application/json", "html": "text/html; charset=utf-8", "sarif": "application/sarif+json"} {
		var b bytes.Buffer
		if err = p.Write(&b, ext); err != nil {
			return nil, err
		}
		pages["/assessment."+ext] = page{kind, b.Bytes()}
	}
	// Keep the draft tied to the synthetic snapshot, including its capture time.
	plan := fmt.Sprintf(`{"schema":"krino.poam/v1","system_id":"synthetic-billing","asset":"5079bded-78d7-42bc-ae47-b4aa4fd04137","snapshot_sha256":"%s","actions":[
 {"framework":"CIS","control":"DEMO-CIS-1","uuid":"bb9deea0-9ed6-4413-a9b7-07c4a18f3574","owner":"platform","action":"Restrict network access.","due":"2027-01-15T00:00:00Z"},
 {"framework":"NIST SP 800-53","control":"DEMO-AC","uuid":"b95c001c-236a-4598-8851-04cbc1cb34ce","owner":"assurance","action":"Review permissions.","due":"2027-02-01T00:00:00Z"}]}`, p.Digest)
	draft, err := report.ExportPOAM(bytes.NewReader(raw), bytes.NewBufferString(plan), time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	if err != nil {
		return nil, err
	}
	pages["/poam.json"] = page{"application/json", draft}
	approval := rand.Text()
	cookie := "krino_eval_" + port
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		site := r.Header.Get("Sec-Fetch-Site")
		if site != "" && site != "same-origin" && site != "none" {
			http.Error(w, "Use localhost directly.", 403)
			return
		}
		if r.Host != "localhost:"+port || r.URL.RawQuery != "" {
			http.Error(w, "Use the localhost URL from quickstart.", 403)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/login" {
			r.Body = http.MaxBytesReader(w, r.Body, 256)
			if r.Header.Get("Origin") != "http://"+r.Host || r.ParseForm() != nil {
				http.Error(w, "Access denied. Return to sign in and check your local key.", 403)
				return
			}
			submitted := []byte(r.PostForm.Get("key"))
			loginSession := session
			if subtle.ConstantTimeCompare(submitted, []byte(reviewer)) == 1 {
				loginSession = approval
			} else if subtle.ConstantTimeCompare(submitted, []byte(key)) != 1 {
				http.Error(w, "Access denied. Check your current local key.", 403)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookie, Value: loginSession, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			destination := "/"
			if loginSession == approval {
				destination = "/local/"
			}
			http.Redirect(w, r, destination, http.StatusSeeOther)
			return
		}
		local := strings.HasPrefix(r.URL.Path, "/local/")
		if r.Method != "GET" && !local {
			http.Error(w, "Method unavailable", 405)
			return
		}
		if r.URL.Path == "/ready" {
			if workspace == nil {
				w.WriteHeader(204)
			} else {
				forward(w, r, workspace, "/local/health", "", "")
			}
			return
		}
		if r.URL.Path == "/login.css" {
			h.Set("Content-Type", "text/css")
			if _, err := fmt.Fprint(w, loginCSS); err != nil {
				return
			}
			return
		}
		data, ok := pages[r.URL.Path]
		if !ok && !local {
			http.NotFound(w, r)
			return
		}
		c, err := r.Cookie(cookie)
		role := "analyst"
		if err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(approval)) == 1 {
			role = "approver"
		} else if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(session)) != 1 {
			if r.URL.Path != "/" {
				http.Error(w, "Sign in first", 401)
				return
			}
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
			if _, err = fmt.Fprint(w, login); err != nil {
				return
			}
			return
		}
		if r.URL.Path == "/local/services" {
			readServices(w, r)
			return
		}
		if local {
			if workspace == nil {
				http.NotFound(w, r)
				return
			}
			forward(w, r, workspace, r.URL.Path, role, c.Value)
			return
		}
		h.Set("Content-Type", data.kind)
		if r.URL.Path != "/" {
			h.Set("Content-Disposition", `attachment; filename="synthetic-`+r.URL.Path[1:]+`"`)
		}
		if _, err = w.Write(data.body); err != nil {
			return
		}
	}), nil
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "services" {
		return publishServices(os.Stdin)
	}
	if len(os.Args) == 2 && (os.Args[1] == "key" || os.Args[1] == "reviewer" || os.Args[1] == "instance") {
		var b []byte
		var err error
		if os.Args[1] == "key" {
			b, err = os.ReadFile(tokenFile)
		} else if os.Args[1] == "instance" {
			b, err = os.ReadFile(instanceFile)
		} else {
			b, err = os.ReadFile(reviewerFile)
		}
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	}
	raw, err := os.ReadFile("/exchange/sample.json")
	if err != nil {
		return err
	}
	var secret [32]byte
	rand.Read(secret[:])
	key := fmt.Sprintf("%x", secret)
	rand.Read(secret[:])
	reviewer := fmt.Sprintf("%x", secret)
	session, workspace := rand.Text(), processor()
	handler, err := dashboardSession(raw, os.Getenv("LOCAL_PORT"), key, reviewer, workspace, session)
	if err != nil {
		return err
	}
	if err = os.Mkdir("/run/evaluation/session", 0700); err != nil {
		return err
	}
	if err = os.WriteFile(tokenFile, []byte(key), 0600); err != nil {
		return err
	}
	if err = os.WriteFile(reviewerFile, []byte(reviewer), 0600); err != nil {
		return err
	}
	// A public, random instance identifier lets the desktop launcher match
	// the forwarded listener with this VM before displaying a credential.
	instance := rand.Text()
	if err = os.WriteFile(instanceFile, []byte(instance), 0600); err != nil {
		return err
	}
	checked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			w.Header().Set("X-Krino-Instance", instance)
		}
		handler.ServeHTTP(w, r)
	})
	srv := http.Server{Addr: ":8080", Handler: checked, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go scanClock(ctx, workspace, session)
	return srv.ListenAndServe()
}
func main() {
	if err := run(); err != nil {
		log.Fatal("Evaluation server failed. Check port configuration and the worker snapshot.")
	}
}
