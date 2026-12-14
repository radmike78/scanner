// Package control projects saved evidence. No XML references are resolved,
// no checks are executed and no compliance certification is inferred.
package control

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

const (
	xccdf  = "http://checklists.nist.gov/xccdf/1.2"
	oval   = "http://oval.mitre.org/XMLSchema/oval-results-5"
	system = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5"
)

var Invalid = errors.New("invalid, ambiguous or unsupported control evidence")

type Claim struct{ Framework, ID, Method, Result string }

// Bound structural complexity before building records. Reject directives,
// references to external processing instructions and multiple roots.
func checkXML(raw []byte) (xml.Name, error) {
	var root xml.Name
	if len(raw) == 0 || len(raw) > 4<<20 {
		return root, Invalid
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for n := 0; n < 100000; n++ {
		token, err := d.Token()
		if err == io.EOF && depth == 0 && root.Local != "" {
			return root, nil
		}
		if err != nil {
			return root, Invalid
		}
		switch v := token.(type) {
		case xml.Directive:
			return root, Invalid
		case xml.ProcInst:
			if n != 0 || v.Target != "xml" {
				return root, Invalid
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(v)) != 0 {
				return root, Invalid
			}
		case xml.StartElement:
			if depth == 0 {
				if root.Local != "" {
					return root, Invalid
				}
				root = v.Name
			}
			depth++
			if root.Space == "" && v.Name.Space != "" {
				return root, Invalid
			}
			if root.Space == xccdf && v.Name.Space != xccdf {
				switch v.Name.Local {
				case "profile", "rule-result", "result", "target", "override", "TestResult":
					return root, Invalid
				}
			}
			if depth > 48 || len(v.Attr) > 64 {
				return root, Invalid
			}
			names := map[xml.Name]bool{}
			for _, a := range v.Attr {
				if a.Name.Space != "" && (a.Name.Local == "idref" || a.Name.Local == "result" || a.Name.Local == "definition_id") {
					return root, Invalid
				}
				if names[a.Name] {
					return root, Invalid
				}
				names[a.Name] = true
			}
		case xml.EndElement:
			depth--
		}
	}
	return root, Invalid
}

type text string

func (v *text) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var value strings.Builder
	for {
		t, err := d.Token()
		if err != nil {
			return Invalid
		}
		switch item := t.(type) {
		case xml.EndElement:
			*v = text(strings.TrimSpace(value.String()))
			return nil
		case xml.CharData:
			if value.Len()+len(item) > 65536 {
				return Invalid
			}
			value.Write(item)
		default:
			return Invalid
		}
	}
}

func Parse(raw []byte, format, target string) ([]Claim, error) {
	if target == "" {
		return nil, Invalid
	}
	root, err := checkXML(raw)
	if err != nil {
		return nil, Invalid
	}
	var rows []Claim
	switch {
	case format == "xccdf" && root.Space == xccdf && (root.Local == "Benchmark" || root.Local == "TestResult"):
		rows, err = readXCCDF(raw, root.Local, target)
	case format == "oval" && root.Space == oval && root.Local == "oval_results":
		rows, err = readOVAL(raw, target)
	case format == "ckl" && root.Space == "" && root.Local == "CHECKLIST":
		rows, err = readChecklist(raw, target)
	default:
		return nil, Invalid
	}
	if err != nil || len(rows) == 0 || len(rows) > 256 {
		return nil, Invalid
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if len(row.ID) == 0 || len(row.ID) > 256 || strings.TrimSpace(row.ID) != row.ID || seen[row.ID] || row.Result == "" {
			return nil, Invalid
		}
		seen[row.ID] = true
	}
	return rows, nil
}

type testResult struct {
	Targets []text `xml:"http://checklists.nist.gov/xccdf/1.2 target"`
	Rules   []struct {
		ID        string     `xml:"idref,attr"`
		Results   []text     `xml:"http://checklists.nist.gov/xccdf/1.2 result"`
		Overrides []struct{} `xml:"http://checklists.nist.gov/xccdf/1.2 override"`
	} `xml:"http://checklists.nist.gov/xccdf/1.2 rule-result"`
}

func readXCCDF(raw []byte, root, target string) ([]Claim, error) {
	var tr testResult
	if root == "Benchmark" {
		var b struct {
			Tests []testResult `xml:"http://checklists.nist.gov/xccdf/1.2 TestResult"`
		}
		if xml.Unmarshal(raw, &b) != nil || len(b.Tests) != 1 {
			return nil, Invalid
		}
		tr = b.Tests[0]
	} else if xml.Unmarshal(raw, &tr) != nil {
		return nil, Invalid
	}
	if len(tr.Targets) != 1 || string(tr.Targets[0]) != target {
		return nil, Invalid
	}
	var rows []Claim
	for _, r := range tr.Rules {
		if len(r.Results) != 1 || len(r.Overrides) > 0 {
			return nil, Invalid
		}
		result := string(r.Results[0])
		switch result {
		case "pass", "fail":
		case "error", "unknown", "notapplicable", "notchecked", "notselected", "informational", "fixed":
			result = "inconclusive"
		default:
			return nil, Invalid
		}
		rows = append(rows, Claim{"OpenSCAP", r.ID, "automated", result})
	}
	return rows, nil
}

func readOVAL(raw []byte, target string) ([]Claim, error) {
	var doc struct {
		Results []struct {
			Systems []struct {
				Definitions []struct {
					Items []struct {
						ID     string `xml:"definition_id,attr"`
						Result string `xml:"result,attr"`
					} `xml:"http://oval.mitre.org/XMLSchema/oval-results-5 definition"`
				} `xml:"http://oval.mitre.org/XMLSchema/oval-results-5 definitions"`
				Facts []struct {
					Info []struct {
						Hosts []text `xml:"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5 primary_host_name"`
					} `xml:"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5 system_info"`
				} `xml:"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5 oval_system_characteristics"`
			} `xml:"http://oval.mitre.org/XMLSchema/oval-results-5 system"`
		} `xml:"http://oval.mitre.org/XMLSchema/oval-results-5 results"`
	}
	if xml.Unmarshal(raw, &doc) != nil || len(doc.Results) != 1 || len(doc.Results[0].Systems) != 1 {
		return nil, Invalid
	}
	s := doc.Results[0].Systems[0]
	if len(s.Facts) != 1 || len(s.Facts[0].Info) != 1 || len(s.Facts[0].Info[0].Hosts) != 1 || string(s.Facts[0].Info[0].Hosts[0]) != target || len(s.Definitions) != 1 {
		return nil, Invalid
	}
	var rows []Claim
	for _, d := range s.Definitions[0].Items {
		switch d.Result {
		case "true", "false", "unknown", "error", "not evaluated", "not applicable":
		default:
			return nil, Invalid
		}
		rows = append(rows, Claim{"OpenSCAP", d.ID, "oval", d.Result})
	}
	return rows, nil
}

func readChecklist(raw []byte, target string) ([]Claim, error) {
	var c struct {
		Assets []struct {
			Hosts []text `xml:"HOST_NAME"`
		} `xml:"ASSET"`
		Vulns []struct {
			Status []text `xml:"STATUS"`
			Data   []struct {
				Attr  []text `xml:"VULN_ATTRIBUTE"`
				Value []text `xml:"ATTRIBUTE_DATA"`
			} `xml:"STIG_DATA"`
		} `xml:"STIGS>iSTIG>VULN"`
	}
	if xml.Unmarshal(raw, &c) != nil || len(c.Assets) != 1 || len(c.Assets[0].Hosts) != 1 || string(c.Assets[0].Hosts[0]) != target {
		return nil, Invalid
	}
	var rows []Claim
	for _, v := range c.Vulns {
		if len(v.Status) != 1 {
			return nil, Invalid
		}
		var ids []string
		for _, d := range v.Data {
			if len(d.Attr) != 1 || len(d.Value) != 1 {
				return nil, Invalid
			}
			if d.Attr[0] == "Vuln_Num" {
				ids = append(ids, string(d.Value[0]))
			}
		}
		if len(ids) != 1 {
			return nil, Invalid
		}
		var result string
		switch v.Status[0] {
		case "Open":
			result = "fail"
		case "NotAFinding":
			result = "pass"
		case "Not_Applicable", "Not_Reviewed":
			result = "inconclusive"
		default:
			return nil, Invalid
		}
		rows = append(rows, Claim{"DISA STIG", ids[0], "manual", result})
	}
	return rows, nil
}

// ProfileResults accepts only a standalone TestResult with a single
// unambiguous profile reference. Never follow the benchmark href.
func ProfileResults(raw []byte, target, profile string) ([]Claim, error) {
	claims, err := Parse(raw, "xccdf", target)
	if err != nil {
		return nil, err
	}
	var doc struct {
		XMLName  xml.Name `xml:"http://checklists.nist.gov/xccdf/1.2 TestResult"`
		Profiles []struct {
			ID string `xml:"idref,attr"`
		} `xml:"http://checklists.nist.gov/xccdf/1.2 profile"`
	}
	if profile == "" || xml.Unmarshal(raw, &doc) != nil || len(doc.Profiles) != 1 || doc.Profiles[0].ID != profile {
		return nil, Invalid
	}
	return claims, nil
}
