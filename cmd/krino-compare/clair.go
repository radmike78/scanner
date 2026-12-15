//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/ingest"
	"github.com/radmike78/scanner/pkg/report"
)

const base = "http://127.0.0.1:6060"
const layerURL = "http://127.0.0.1:8765/fixture.tar"

func request(req *http.Request, token string, status int) ([]byte, error) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if req.Method == "POST" {
		req.Header.Set("Content-Type", "application/vnd.clair.manifest.v1+json")
	}
	tr := http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	res, err := tr.RoundTrip(req) // No redirects or proxies.
	if err != nil {
		return nil, errors.New("Clair transport failed")
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		// Never echo service text, URLs, credentials or arbitrary headers.
		return nil, fmt.Errorf("Clair %s returned %d", req.Method, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return nil, errors.New("invalid Clair response")
	}
	return b, nil
}

type pkg struct{ ID, Name, Version string }
type clairDoc struct {
	Hash            string `json:"manifest_hash"`
	State           string
	Success         bool
	Packages        map[string]pkg
	Vulnerabilities map[string]struct {
		ID, Name string
		Severity string `json:"normalized_severity"`
		Fix      string `json:"fixed_in_version"`
	}
	Links map[string][]string `json:"package_vulnerabilities"`
}

func (t target) packageID(b []byte) (string, clairDoc, error) {
	var d clairDoc
	if json.Unmarshal(b, &d) == nil && d.Hash == t.manifest && len(d.Packages) == 1 {
		for key, p := range d.Packages {
			if key != "" && key == p.ID && p.Name == marker && p.Version == t.version {
				return key, d, nil
			}
		}
	}
	return "", d, errors.New("Clair inventory mismatch")
}
func (t target) clair(ctx context.Context, token string, w *interval, dispatched func()) (data []byte, err error) {
	defer func() {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}()
	// Serve exactly the verified layer to this disposable network namespace.
	l, err := net.Listen("tcp", "127.0.0.1:8765")
	if err != nil {
		return nil, errors.New("fixture socket unavailable")
	}
	srv := http.Server{ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxHeaderBytes: 4096,
		Handler: http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.RequestURI != "/fixture.tar" {
				http.NotFound(out, r)
				return
			}
			out.Header().Set("Content-Type", "application/vnd.oci.image.layer.v1.tar")
			http.ServeContent(out, r, "fixture.tar", time.Time{}, bytes.NewReader(t.blob))
		})}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	defer func() {
		if srv.Close() != nil || !errors.Is(<-done, http.ErrServerClosed) {
			err = errors.New("layer server failed")
		}
	}()
	body, err := json.Marshal(object{"hash": t.manifest, "layers": []object{{"hash": "sha256:" + t.layer, "uri": layerURL}}})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/indexer/api/v1/index_report", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// Release the native task only once the index request has actually
	// been written. The caller also releases it on every failure path.
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				dispatched()
			}
		},
	}))
	w.start = time.Now()
	indexed, err := request(req, token, http.StatusCreated)
	if err != nil {
		return nil, err
	}
	id, index, err := t.packageID(indexed)
	if err != nil || !index.Success || index.State != "IndexFinished" {
		return nil, errors.New("Clair did not finish indexing the marker")
	}
	req, err = http.NewRequestWithContext(ctx, "GET", base+"/matcher/api/v1/vulnerability_report/"+t.manifest, nil)
	if err != nil {
		return nil, err
	}
	data, err = request(req, token, 200)
	w.end = time.Now()
	if err != nil {
		return nil, err
	}
	key, d, err := t.packageID(data)
	if err != nil || id != key || d.Vulnerabilities == nil || d.Links == nil || len(d.Vulnerabilities) > 1 || len(d.Links) > 1 || len(d.Links[id]) != len(d.Vulnerabilities) {
		return nil, errors.New("invalid Clair report")
	}
	for k, ids := range d.Links {
		if k != id {
			return nil, errors.New("wrong Clair package")
		}
		for _, v := range ids {
			adv := d.Vulnerabilities[v]
			if v == "" || adv.ID != v || adv.Name != rule || adv.Fix != "fixed="+cases[1].version {
				return nil, errors.New("unmapped Clair advisory")
			}
		}
	}
	return data, nil
}

func (t target) observations(engine string, b []byte) ([]report.Observation, error) {
	out := []report.Observation{}
	add := func(id, severity, proposal string) {
		// Only this synthetic advisory has a known, single fixed boundary.
		// Preserve the scanner wording and leave other proposals distinct.
		impact := "Inert fixture only"
		if engine == "trivy" && proposal == ">= "+cases[1].version || engine == "clair" && proposal == "fixed="+cases[1].version {
			impact += " · Reported fix " + proposal
			proposal = cases[1].version
		}
		out = append(out, report.Observation{Advisory: id, Component: t.inventory.Packages[0].PURL, Installed: t.version, Severity: strings.ToLower(severity), Proposal: proposal, Impact: impact})
	}
	var findings []finding.Finding
	switch engine {
	case "clair":
		_, d, err := t.packageID(b)
		if err != nil {
			return nil, err
		}
		for _, v := range d.Vulnerabilities {
			add(v.Name, v.Severity, v.Fix)
		}
	case "krino":
		if json.Unmarshal(b, &findings) != nil {
			return nil, errors.New("bad native evidence")
		}
	default:
		r, err := ingest.Parse(b, t.inventory)
		if err != nil {
			return nil, err
		}
		findings = r.Findings
	}
	for _, f := range findings {
		if f.RuleID != rule || f.Package == nil || f.Package.Version != t.version {
			return nil, errors.New("wrong package")
		}
		add(f.RuleID, string(f.Severity), f.FixedVersion)
	}
	return out, nil
}
