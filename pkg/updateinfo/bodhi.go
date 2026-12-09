package updateinfo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BodhiURL is Fedora's update system. Its history is complete: the
// repositories' updateinfo describes only updates still current, so an
// update superseded by a later one takes its CVEs out of the repository
// data, while Bodhi keeps every update ever pushed.
const BodhiURL = "https://bodhi.fedoraproject.org/updates/"

// FetchBodhi returns every stable security update for a Fedora release.
// Package names are source packages (Koji builds), which the matcher
// resolves to installed binaries through their source rpm.
//
// Bodhi's pages are heavy (each update carries its comments) and a
// release has a few dozen of them, so after the first page tells how many
// there are, the rest are fetched six at a time, each retried up to three
// times.
func FetchBodhi(ctx context.Context, client *http.Client, base, release string) ([]Advisory, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if base == "" {
		base = BodhiURL
	}
	first, pages, err := bodhiPage(ctx, client, base, release, 1)
	if err != nil {
		return nil, err
	}
	if pages > 1000 {
		return nil, fmt.Errorf("bodhi reports %d pages", pages)
	}
	results := make([][]Advisory, pages+1)
	results[1] = first
	errs := make([]error, pages+1)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				for attempt := 0; attempt < 3; attempt++ {
					results[p], _, errs[p] = bodhiPage(ctx, client, base, release, p)
					if errs[p] == nil || ctx.Err() != nil {
						break
					}
				}
			}
		}()
	}
	for p := 2; p <= pages; p++ {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	var out []Advisory
	for p := 1; p <= pages; p++ {
		if errs[p] != nil {
			return nil, errs[p]
		}
		out = append(out, results[p]...)
	}
	return out, nil
}

func bodhiPage(ctx context.Context, client *http.Client, base, release string, page int) ([]Advisory, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	q := url.Values{"releases": {"F" + release}, "type": {"security"}, "status": {"stable"},
		"rows_per_page": {"100"}, "page": {strconv.Itoa(page)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("bodhi page %d: %w", page, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("bodhi page %d: %s", page, resp.Status)
	}
	var body struct {
		Pages   int `json:"pages"`
		Updates []struct {
			Alias      string `json:"alias"`
			Title      string `json:"title"`
			Severity   string `json:"severity"`
			Notes      string `json:"notes"`
			DateStable string `json:"date_stable"`
			Builds     []struct {
				NVR   string `json:"nvr"`
				Epoch int    `json:"epoch"`
				Type  string `json:"type"`
			} `json:"builds"`
			Bugs []struct {
				Title string `json:"title"`
			} `json:"bugs"`
		} `json:"updates"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<20)).Decode(&body); err != nil {
		return nil, 0, fmt.Errorf("bodhi page %d: %w", page, err)
	}
	var out []Advisory
	for _, u := range body.Updates {
		a := Advisory{ID: u.Alias, Type: "security", Severity: u.Severity, Title: u.Title, Issued: u.DateStable}
		seen := map[string]bool{}
		text := u.Notes
		for _, b := range u.Bugs {
			text += "\n" + b.Title
		}
		for _, c := range cveRE.FindAllString(text, -1) {
			if !seen[c] {
				seen[c] = true
				a.CVEs = append(a.CVEs, c)
			}
		}
		for _, b := range u.Builds {
			if b.Type != "" && b.Type != "rpm" {
				continue // container and flatpak builds
			}
			name, version, rel, ok := splitNVR(b.NVR)
			if !ok {
				continue
			}
			epoch := ""
			if b.Epoch > 0 {
				epoch = strconv.Itoa(b.Epoch)
			}
			a.Packages = append(a.Packages, Package{Name: name, Epoch: epoch, Version: version, Release: rel})
		}
		out = append(out, a)
	}
	return out, body.Pages, nil
}

// splitNVR splits name-version-release; names may contain hyphens.
func splitNVR(nvr string) (name, version, release string, ok bool) {
	r := strings.LastIndexByte(nvr, '-')
	if r <= 0 {
		return "", "", "", false
	}
	v := strings.LastIndexByte(nvr[:r], '-')
	if v <= 0 {
		return "", "", "", false
	}
	return nvr[:v], nvr[v+1 : r], nvr[r+1:], true
}
