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
	get(monitor, "/ready", 204, "")
	get(monitor, "/health", 204, "")
	get(monitor, "/metrics", 200, "krino_console_review_events 2")
	get(monitor, "/", 403, "")
	get(viewer, "/metrics", 403, "")
	get(viewer, "/", 200, "Demo checkout")
	get(viewer, "/history.json", 200, "approve")
	get(viewer, "/assessment.xlsx", 200, "PK")
	get(viewer, "/assessment.json", 200, "Demo checkout")
	if r, err := client("").Get(base + "/ready"); err == nil {
		r.Body.Close()
		panic("anonymous connection accepted")
	}
	fmt.Println("Containerized loopback mTLS, approved history, dashboard, JSON, XLSX, monitor probes and viewer/monitor denials verified")
}
