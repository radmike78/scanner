package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestEvaluation(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/evaluation/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("ab", 32)
	h, err := dashboard(raw, "8080", key)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "http://localhost:8080"
	request := func(method, path, from, body string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Origin", from)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), key) {
			t.Fatalf("%s response %d", path, w.Code)
		}
		return w
	}
	request("GET", "http://remote.invalid:8080/ready", "", "", nil, 403)
	request("GET", origin+"/ready", "", "", nil, 204)
	request("GET", origin+"/?key=hidden", "", "", nil, 403)
	request("POST", origin+"/decision", origin, "", nil, 405)
	for _, from := range []string{"", "https://untrusted.invalid", "http://localhost:8081"} {
		request("POST", origin+"/login", from, "key="+key, nil, 403)
	}
	request("POST", origin+"/login", origin, "key=wrong", nil, 403)
	request("POST", origin+"/login", origin, "key="+key+"&x="+strings.Repeat("x", 256), nil, 403)
	login := request("POST", origin+"/login", origin, "key="+key, nil, 303)
	c := login.Result().Cookies()[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe cookie")
	}
	for _, path := range []string{"sample.json", "assessment.json", "assessment.xlsx", "assessment.html", "assessment.csv", "assessment.sarif", "poam.json"} {
		request("GET", origin+"/"+path, "", "", nil, 401)
		page := request("GET", origin+"/"+path, "", "", c, 200)
		if page.Body.Len() < 100 || !strings.Contains(page.Header().Get("Content-Disposition"), "synthetic-") {
			t.Fatal(path)
		}
		if path == "sample.json" && !bytes.Equal(page.Body.Bytes(), raw) {
			t.Fatal("snapshot mismatch")
		}
	}
	page := request("GET", origin+"/", "", "", c, 200)
	if !strings.Contains(page.Body.String(), "What are you looking to do?") {
		t.Fatal("missing dashboard")
	}
	if _, err = dashboard(raw[:20], "8080", key); err == nil {
		t.Fatal("accepted incomplete snapshot")
	}
	if _, err = dashboard(raw, "80", key); err == nil {
		t.Fatal("accepted privileged port")
	}
}
