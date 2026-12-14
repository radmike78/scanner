// Command krino-eval serves one synthetic, read-only assessment. It never opens
// a platform connection, accepts uploads or exposes management operations.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/pkg/report"
)

const tokenFile = "/run/evaluation/key"
const login = `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width, initial-scale=1">
<title>Krino · Local evaluation</title>
<body><main><h1>Krino · Local evaluation</h1>
<p>Explore synthetic workloads and findings. Live integrations are disabled.</p>
<form action="/login" method="post"><label>Local access key
<input type="password" name="key" required maxlength="64" autocomplete="off" autofocus></label>
<button>Open dashboard</button></form>
<p>Run <code>./quickstart.sh</code> again in your terminal to see your key.</p></main></body></html>`

type page struct {
	kind string
	body []byte
}

func dashboard(raw []byte, port, key string) (http.Handler, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 || strconv.Itoa(n) != port || len(key) != 64 {
		return nil, errors.New("invalid settings")
	}
	p, err := report.ReadPortfolio(bytes.NewReader(raw), false, "")
	if err != nil {
		return nil, err
	}
	var html bytes.Buffer
	if err = console.Render(&html, p, console.Session{Evaluation: true}); err != nil {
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
	session := rand.Text()
	cookie := "krino_eval_" + port
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		if r.Host != "localhost:"+port || r.URL.RawQuery != "" || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "Use the localhost URL from quickstart.", 403)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/login" {
			r.Body = http.MaxBytesReader(w, r.Body, 256)
			if r.Header.Get("Origin") != "http://"+r.Host || r.ParseForm() != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("key")), []byte(key)) != 1 {
				http.Error(w, "Access denied. Return to sign in and check your local key.", 403)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookie, Value: session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.Method != "GET" {
			http.Error(w, "Method unavailable", 405)
			return
		}
		if r.URL.Path == "/ready" {
			w.WriteHeader(204)
			return
		}
		data, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		c, err := r.Cookie(cookie)
		if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(session)) != 1 {
			if r.URL.Path != "/" {
				http.Error(w, "Sign in first", 401)
				return
			}
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
			if _, err = fmt.Fprint(w, login); err != nil {
				return
			}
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
	if len(os.Args) == 2 && os.Args[1] == "key" {
		b, err := os.ReadFile(tokenFile)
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
	handler, err := dashboard(raw, os.Getenv("LOCAL_PORT"), key)
	if err != nil {
		return err
	}
	if err = os.WriteFile(tokenFile, []byte(key), 0600); err != nil {
		return err
	}
	srv := http.Server{Addr: ":8080", Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	return srv.ListenAndServe()
}
func main() {
	if err := run(); err != nil {
		log.Fatal("Evaluation server failed. Check port configuration and the worker snapshot.")
	}
}
