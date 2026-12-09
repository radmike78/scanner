// Package oracleoval reads Oracle Linux's OVAL feed
// (https://linux.oracle.com/security/oval/com.oracle.elsa-all.xml.bz2):
// every ELSA for every Oracle Linux release, including those published only
// to Extended Support subscribers after a release leaves public support,
// which the public yum repositories no longer carry.
package oracleoval

import (
	"bufio"
	"compress/bzip2"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// URL is the feed of every ELSA.
const URL = "https://linux.oracle.com/security/oval/com.oracle.elsa-all.xml.bz2"

// Advisory is one ELSA for one Oracle Linux release.
type Advisory struct {
	ID       string
	Title    string
	Severity string
	Issued   string
	Release  string // Oracle Linux major release: "7", "8", "9"
	CVEs     []string
	Fixed    map[string]string // package name -> fixed [epoch:]version-release
}

type criteria struct {
	Criteria  []criteria  `xml:"criteria"`
	Criterion []criterion `xml:"criterion"`
}

type criterion struct {
	TestRef string `xml:"test_ref,attr"`
	Comment string `xml:"comment,attr"`
}

type definition struct {
	Class    string `xml:"class,attr"`
	Metadata struct {
		Title      string   `xml:"title"`
		Platforms  []string `xml:"affected>platform"`
		References []struct {
			Source string `xml:"source,attr"`
			RefID  string `xml:"ref_id,attr"`
		} `xml:"reference"`
		Advisory struct {
			Severity string `xml:"severity"`
			Issued   struct {
				Date string `xml:"date,attr"`
			} `xml:"issued"`
		} `xml:"advisory"`
	} `xml:"metadata"`
	Criteria criteria `xml:"criteria"`
}

var releaseRE = regexp.MustCompile(`^Oracle Linux (\d+)$`)

// Parse reads the feed. Definitions, tests, objects and states are
// separate sections, so the definitions are kept until the tests that give
// them meaning have been read.
func Parse(r io.Reader) ([]Advisory, error) {
	dec := xml.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	var defs []definition
	tests := map[string][2]string{} // test id -> object id, state id
	objects := map[string]string{}  // object id -> package name
	states := map[string]string{}   // state id -> evr the package must be less than
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "definition":
			var d definition
			if err := dec.DecodeElement(&d, &se); err != nil {
				return nil, err
			}
			if d.Class == "patch" {
				defs = append(defs, d)
			}
		case "rpminfo_test":
			var t struct {
				ID     string `xml:"id,attr"`
				Object struct {
					Ref string `xml:"object_ref,attr"`
				} `xml:"object"`
				State struct {
					Ref string `xml:"state_ref,attr"`
				} `xml:"state"`
			}
			if err := dec.DecodeElement(&t, &se); err != nil {
				return nil, err
			}
			tests[t.ID] = [2]string{t.Object.Ref, t.State.Ref}
		case "rpminfo_object":
			var o struct {
				ID   string `xml:"id,attr"`
				Name string `xml:"name"`
			}
			if err := dec.DecodeElement(&o, &se); err != nil {
				return nil, err
			}
			objects[o.ID] = strings.TrimSpace(o.Name)
		case "rpminfo_state":
			var s struct {
				ID  string `xml:"id,attr"`
				EVR struct {
					Operation string `xml:"operation,attr"`
					Value     string `xml:",chardata"`
				} `xml:"evr"`
			}
			if err := dec.DecodeElement(&s, &se); err != nil {
				return nil, err
			}
			if s.EVR.Operation == "less than" {
				states[s.ID] = strings.TrimSpace(s.EVR.Value)
			}
		}
	}

	var out []Advisory
	for _, d := range defs {
		a := Advisory{Title: strings.TrimSpace(d.Metadata.Title), Severity: strings.TrimSpace(d.Metadata.Advisory.Severity), Issued: d.Metadata.Advisory.Issued.Date, Fixed: map[string]string{}}
		for _, ref := range d.Metadata.References {
			switch ref.Source {
			case "elsa":
				a.ID = ref.RefID
			case "CVE":
				a.CVEs = append(a.CVEs, ref.RefID)
			}
		}
		var walk func(c criteria)
		walk = func(c criteria) {
			for _, cr := range c.Criterion {
				t, ok := tests[cr.TestRef]
				if !ok {
					continue
				}
				name, evr := objects[t[0]], states[t[1]]
				if name != "" && evr != "" {
					a.Fixed[name] = evr
				}
			}
			for _, sub := range c.Criteria {
				walk(sub)
			}
		}
		walk(d.Criteria)
		if a.ID == "" || len(a.CVEs) == 0 || len(a.Fixed) == 0 {
			continue
		}
		for _, p := range d.Metadata.Platforms {
			if m := releaseRE.FindStringSubmatch(strings.TrimSpace(p)); m != nil {
				b := a
				b.Release = m[1]
				out = append(out, b)
			}
		}
	}
	return out, nil
}

// Fetch downloads and parses the feed over HTTPS from Oracle.
func Fetch(ctx context.Context, client *http.Client, url string) ([]Advisory, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if url == "" {
		url = URL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return Parse(bzip2.NewReader(io.LimitReader(resp.Body, 256<<20)))
}
