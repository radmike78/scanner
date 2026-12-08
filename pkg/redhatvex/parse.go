// Package redhatvex reads Red Hat's CSAF VEX documents for what Red Hat's
// fix advisories cannot say: which packages are affected by a CVE that has
// no fix, a deferred fix, or none planned. Red Hat publishes one VEX
// document per CVE (https://security.access.redhat.com/data/csaf/v2/vex/);
// this package keeps only the unfixed rpm entries, in a small local index.
package redhatvex

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
)

// State is Red Hat's statement about an affected package with no fix.
type State string

const (
	Affected           State = "affected"            // none_available: Affected
	FixDeferred        State = "fix_deferred"        // none_available: Fix deferred
	WillNotFix         State = "will_not_fix"        // no_fix_planned: Will not fix
	OutOfSupport       State = "out_of_support"      // no_fix_planned: Out of support scope
	UnderInvestigation State = "under_investigation" // not yet assessed
)

// Row is one unfixed (product, package) pair for a CVE.
type Row struct {
	// Product is the product's CPE after cpe:/o:redhat: or cpe:/a:redhat:,
	// lower-cased: enterprise_linux:9, openshift:4.16::el9.
	Product string `json:"p"`
	// Package is the rpm name as Red Hat lists it: a binary package, or a
	// source package when Source is set (gawk.src).
	Package string `json:"n"`
	Source  bool   `json:"s,omitempty"`
	// Module is the RHEL 8+ module stream (nodejs:18) for a modular build.
	Module string `json:"m,omitempty"`
	State  State  `json:"st"`
	// Impact is Red Hat's rating: Low, Moderate, Important, Critical.
	Impact string `json:"i,omitempty"`
	CVSS   string `json:"v,omitempty"`
}

// Record is what the index keeps for one CVE: rows sharing a product and
// statement are grouped, because Red Hat lists every binary package of a
// build separately (hundreds for a kernel CVE) with the same statement.
type Record struct {
	Title  string  `json:"t,omitempty"`
	Groups []Group `json:"g"`
}

// Group is one statement about a set of packages in one product.
type Group struct {
	Product  string   `json:"p"`
	State    State    `json:"st"`
	Impact   string   `json:"i,omitempty"`
	CVSS     string   `json:"v,omitempty"`
	Module   string   `json:"m,omitempty"`
	Packages []string `json:"n,omitempty"` // binary package names
	Sources  []string `json:"s,omitempty"` // source package names
}

// Rows expands a record's groups.
func (r Record) Rows() []Row {
	var out []Row
	for _, g := range r.Groups {
		for _, n := range g.Packages {
			out = append(out, Row{Product: g.Product, Package: n, Module: g.Module, State: g.State, Impact: g.Impact, CVSS: g.CVSS})
		}
		for _, n := range g.Sources {
			out = append(out, Row{Product: g.Product, Package: n, Source: true, Module: g.Module, State: g.State, Impact: g.Impact, CVSS: g.CVSS})
		}
	}
	return out
}

// NewRecord groups rows into a record.
func NewRecord(title string, rows []Row) Record { return Record{Title: title, Groups: group(rows)} }

// group collects rows into groups, in a stable order.
func group(rows []Row) []Group {
	type key struct{ p, st, i, v, m string }
	idx := map[key]int{}
	var out []Group
	for _, r := range rows {
		k := key{r.Product, string(r.State), r.Impact, r.CVSS, r.Module}
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, Group{Product: r.Product, State: r.State, Impact: r.Impact, CVSS: r.CVSS, Module: r.Module})
		}
		if r.Source {
			out[i].Sources = append(out[i].Sources, r.Package)
		} else {
			out[i].Packages = append(out[i].Packages, r.Package)
		}
	}
	return out
}

type document struct {
	Document struct {
		Tracking struct {
			ID string `json:"id"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches      []branch `json:"branches"`
		Relationships []struct {
			FullProductName struct {
				ProductID string `json:"product_id"`
			} `json:"full_product_name"`
			ProductReference          string `json:"product_reference"`
			RelatesToProductReference string `json:"relates_to_product_reference"`
		} `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE           string `json:"cve"`
		Title         string `json:"title"`
		ProductStatus struct {
			KnownAffected      []string `json:"known_affected"`
			UnderInvestigation []string `json:"under_investigation"`
		} `json:"product_status"`
		Remediations []struct {
			Category   string   `json:"category"`
			Details    string   `json:"details"`
			ProductIDs []string `json:"product_ids"`
		} `json:"remediations"`
		Threats []struct {
			Category   string   `json:"category"`
			Details    string   `json:"details"`
			ProductIDs []string `json:"product_ids"`
		} `json:"threats"`
		Scores []struct {
			CVSSv3 struct {
				VectorString string `json:"vectorString"`
			} `json:"cvss_v3"`
			Products []string `json:"products"`
		} `json:"scores"`
	} `json:"vulnerabilities"`
}

type branch struct {
	Category string   `json:"category"`
	Name     string   `json:"name"`
	Branches []branch `json:"branches"`
	Product  *struct {
		ProductID string `json:"product_id"`
		Helper    struct {
			CPE  string `json:"cpe"`
			PURL string `json:"purl"`
		} `json:"product_identification_helper"`
	} `json:"product"`
}

// Parse reads one VEX document and returns its CVE and the unfixed rpm
// rows. A CVE with nothing unfixed returns an empty record.
func Parse(r io.Reader) (string, Record, error) {
	var d document
	if err := json.NewDecoder(io.LimitReader(r, 256<<20)).Decode(&d); err != nil {
		return "", Record{}, err
	}
	if len(d.Vulnerabilities) == 0 {
		return "", Record{}, fmt.Errorf("%s: no vulnerability", d.Document.Tracking.ID)
	}
	v := d.Vulnerabilities[0]
	cve := v.CVE
	if cve == "" {
		cve = strings.ToUpper(d.Document.Tracking.ID)
	}

	cpes := map[string]string{}  // product_name id -> qualifier
	purls := map[string]string{} // product_version id -> purl
	var walk func([]branch)
	walk = func(bs []branch) {
		for _, b := range bs {
			if b.Product != nil {
				if b.Product.Helper.CPE != "" {
					cpes[b.Product.ProductID] = qualifier(b.Product.Helper.CPE)
				}
				if b.Product.Helper.PURL != "" {
					purls[b.Product.ProductID] = b.Product.Helper.PURL
				}
			}
			walk(b.Branches)
		}
	}
	walk(d.ProductTree.Branches)
	type rel struct{ component, product string }
	rels := map[string]rel{}
	for _, r := range d.ProductTree.Relationships {
		rels[r.FullProductName.ProductID] = rel{r.ProductReference, r.RelatesToProductReference}
	}

	state := map[string]State{}
	for _, rm := range v.Remediations {
		var s State
		switch {
		case rm.Category == "none_available" && strings.EqualFold(rm.Details, "Fix deferred"):
			s = FixDeferred
		case rm.Category == "none_available":
			s = Affected
		case rm.Category == "no_fix_planned" && strings.Contains(strings.ToLower(rm.Details), "out of support"):
			s = OutOfSupport
		case rm.Category == "no_fix_planned":
			s = WillNotFix
		default:
			continue
		}
		for _, id := range rm.ProductIDs {
			state[id] = s
		}
	}
	impact := map[string]string{}
	for _, t := range v.Threats {
		if t.Category == "impact" {
			for _, id := range t.ProductIDs {
				impact[id] = t.Details
			}
		}
	}
	vector := map[string]string{}
	for _, s := range v.Scores {
		for _, id := range s.Products {
			vector[id] = s.CVSSv3.VectorString
		}
	}

	var rows []Row
	add := func(id string, s State) {
		rl, ok := rels[id]
		if !ok {
			return
		}
		product := cpes[rl.product]
		name, source, module, ok := rpmComponent(purls[rl.component])
		if product == "" || !ok {
			return // not a Red Hat product CPE, or not an rpm (a container image, a jar)
		}
		rows = append(rows, Row{
			Product: product, Package: name, Source: source, Module: module,
			State: s, Impact: impact[id], CVSS: vector[id],
		})
	}
	for _, id := range v.ProductStatus.KnownAffected {
		s, ok := state[id]
		if !ok {
			s = Affected
		}
		add(id, s)
	}
	for _, id := range v.ProductStatus.UnderInvestigation {
		add(id, UnderInvestigation)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		return a.Package < b.Package
	})
	rec := Record{Title: v.Title, Groups: group(rows)}
	return cve, rec, nil
}

// qualifier turns cpe:/o:redhat:enterprise_linux:9 into enterprise_linux:9.
// RHEL 6 and 7 are now listed under Extended Life (rhel_els), which is the
// same release an image's repositories call enterprise_linux.
func qualifier(cpe string) string {
	for _, p := range []string{"cpe:/a:redhat:", "cpe:/o:redhat:"} {
		if rest, ok := strings.CutPrefix(strings.ToLower(cpe), p); ok {
			if r, ok := strings.CutPrefix(rest, "rhel_els:"); ok {
				return "enterprise_linux:" + r
			}
			return rest
		}
	}
	return ""
}

// rpmComponent reads pkg:rpm/redhat/NAME?arch=src&rpmmod=nodejs:18:...
func rpmComponent(purl string) (name string, source bool, module string, ok bool) {
	rest, found := strings.CutPrefix(purl, "pkg:rpm/redhat/")
	if !found {
		return "", false, "", false
	}
	path, query, _ := strings.Cut(rest, "?")
	path, _, _ = strings.Cut(path, "@")
	name, err := url.PathUnescape(path)
	if err != nil || name == "" {
		return "", false, "", false
	}
	q, _ := url.ParseQuery(query)
	if mod := q.Get("rpmmod"); mod != "" {
		parts := strings.SplitN(mod, ":", 3)
		if len(parts) >= 2 {
			module = parts[0] + ":" + parts[1]
		}
	}
	return name, q.Get("arch") == "src", module, true
}
