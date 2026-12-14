// Run in the disposable console's isolated network namespace.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func require(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	ca, err := os.ReadFile("/client/ca")
	require(err)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		panic("CA")
	}
	base := "https://127.0.0.1:8443"
	client := func(name string) *http.Client {
		config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
		if name != "" {
			cert, err := tls.LoadX509KeyPair("/client/"+name+".crt", "/client/"+name+".key")
			require(err)
			config.Certificates = []tls.Certificate{cert}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: config}, Timeout: 5 * time.Second}
	}
	monitor := client("monitor")
	viewer := client("viewer")
	get := func(c *http.Client, path string, want int, contains string) {
		r, err := c.Get(base + path)
		require(err)
		defer r.Body.Close()
		data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		require(err)
		if r.StatusCode != want || !bytes.Contains(data, []byte(contains)) {
			panic(fmt.Sprintf("unexpected response on %s (%d)", path, r.StatusCode))
		}
	}
	if _, err := os.Stat("/client/retired.crt"); err == nil {
		get(client("retired"), "/metrics", 403, "")
		fmt.Println("Retired monitor key rejected")
	} else if !os.IsNotExist(err) {
		panic("rotation")
	}
	get(monitor, "/ready", 204, "")
	get(monitor, "/health", 204, "")
	get(monitor, "/metrics", 200, "krino_console_review_events 2")
	get(monitor, "/", 403, "")
	get(viewer, "/metrics", 403, "")
	get(viewer, "/", 200, "Demo checkout")
	get(viewer, "/history.json", 200, "approve")
	get(viewer, "/assessment.xlsx", 200, "PK")
	get(viewer, "/assessment.json", 200, "Demo checkout")
	// Real authenticated negative requests to the isolated deployed console.
	for _, tc := range []struct {
		method, path, body string
		headers            http.Header
	}{
		{"GET", "/assessment.json", "", http.Header{"Origin": {"https://foreign.invalid"}}},
		{"GET", "/assessment.json", "", http.Header{"Sec-Fetch-Site": {"same-origin", "cross-site"}}},
		{"GET", "/assessment.json", "unexpected", http.Header{}},
		{"GET", "/history.json?tenant=green", "", http.Header{}},
		{"GET", "/history.json", "", http.Header{"Authorization": {"Bearer rejected"}}},
		{"POST", "/decision", "{}", http.Header{"Origin": {base}, "Content-Type": {"application/json"}, "X-Krino-Intent": {"review"}, "X-Forwarded-User": {"approver"}}},
	} {
		req, err := http.NewRequest(tc.method, base+tc.path, bytes.NewBufferString(tc.body))
		require(err)
		req.Header = tc.headers
		res, err := viewer.Do(req)
		require(err)
		data, err := io.ReadAll(io.LimitReader(res.Body, 1024))
		require(res.Body.Close())
		require(err)
		if res.StatusCode != 403 || res.Header.Get("Cache-Control") != "no-store" || string(data) != "Forbidden\n" {
			panic("authenticated denial boundary")
		}
	}
	get(monitor, "/metrics", 200, "krino_console_review_events 2")
	if r, err := client("").Get(base + "/ready"); err == nil {
		require(r.Body.Close())
		panic("anonymous connection accepted")
	}
	fmt.Println("Containerized loopback mTLS, approved history, dashboard, JSON, XLSX, monitor probes and viewer/monitor denials verified")
}
