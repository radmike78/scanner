package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

var rpmPackage = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9+_.-]*:[a-zA-Z0-9_]+$`)
var rpmEVR = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9.+~^_]+-[A-Za-z0-9.+~^_]+$`)

// Read only an independently extracted Debian status file. Refuse ambiguous
// records, pending operations and fields continued into identity data.
func (e *guestExport) statusFile(raw []byte, seen map[string]bool) bool {
	if !bytes.HasSuffix(raw, []byte("\n\n")) || !utf8.Valid(raw) || bytes.ContainsAny(raw, "\r\x00") {
		return false
	}
	for stanza := range strings.SplitSeq(string(raw[:len(raw)-2]), "\n\n") {
		if len(seen) >= 10000 || len(stanza) > 256<<10 {
			return false
		}
		fields := map[string]string{}
		previous := ""
		for line := range strings.SplitSeq(stanza, "\n") {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				switch previous {
				case "", "architecture", "package", "version", "status":
					return false
				}
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			name = strings.ToLower(name)
			if _, dup := fields[name]; !ok || dup || !fieldName.MatchString(name) || len(fields) >= 256 {
				return false
			}
			fields[name] = strings.TrimSpace(value)
			previous = name
		}
		id := fields["package"] + ":" + fields["architecture"]
		if seen[id] || !debName.MatchString(id) || !label(id) {
			return false
		}
		seen[id] = true
		switch fields["status"] {
		case "deinstall ok config-files", "purge ok not-installed":
			continue
		case "install ok installed", "hold ok installed":
			v := fields["version"]
			if !label(v) || !debVersion.MatchString(v) {
				return false
			}
			e.Packages = append(e.Packages, installed{id, v})
		default:
			return false
		}
	}
	return true
}

var fieldName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Accept one bounded page. An exact match proves membership only, never
// that the management inventory is exhaustive or current.
func (e *guestExport) selectMachine() bool {
	if e.Page == nil {
		return e.matches()
	}
	if e.Object != nil || e.Platform == "physical" {
		return false
	}
	var rows []jsontext.Value
	switch e.Platform {
	case "vmware":
		if json.Unmarshal(e.Page, &rows) != nil {
			return false
		}
	case "nutanix":
		var page struct {
			Entities []jsontext.Value `json:"entities"`
		}
		if json.Unmarshal(e.Page, &page) != nil {
			return false
		}
		rows = page.Entities
	case "openshift_virtualization":
		var page struct {
			Kind    string           `json:"kind"`
			Version string           `json:"apiVersion"`
			Items   []jsontext.Value `json:"items"`
		}
		if json.Unmarshal(e.Page, &page) != nil || page.Kind != "VirtualMachineList" || page.Version != "kubevirt.io/v1" {
			return false
		}
		rows = page.Items
	default:
		return false
	}
	if len(rows) == 0 || len(rows) > 1000 {
		return false
	}
	found := false
	for _, row := range rows {
		e.Object = row
		if e.matches() {
			if found {
				return false
			}
			found = true
		}
	}
	return found
}

type gpuExport struct {
	CSV     string         `json:"nvidia_smi_csv"`
	Toolkit jsontext.Value `json:"cuda_version_json,omitempty"`
}

func (e *gpuExport) devices() ([]accelerator, string, bool) {
	if len(e.CSV) > 32768 || !strings.HasSuffix(e.CSV, "\n") {
		return nil, "", false
	}
	rows := csv.NewReader(strings.NewReader(e.CSV))
	rows.FieldsPerRecord = 3
	rows.TrimLeadingSpace = true
	var out []accelerator
	seen := map[string]bool{}
	for {
		row, err := rows.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(out) >= 64 || !gpuID.MatchString(row[0]) || seen[strings.ToLower(row[0])] || !label(row[1]) || !dottedVersion.MatchString(row[2]) || len(row[2]) > 64 {
			return nil, "", false
		}
		seen[strings.ToLower(row[0])] = true
		out = append(out, accelerator{Model: row[1], Driver: row[2]})
	}
	var toolkit struct {
		CUDA struct {
			Version string `json:"version"`
		} `json:"cuda"`
	}
	if e.Toolkit != nil && (json.Unmarshal(e.Toolkit, &toolkit) != nil || !dottedVersion.MatchString(toolkit.CUDA.Version) || len(toolkit.CUDA.Version) > 64) {
		return nil, "", false
	}
	return out, toolkit.CUDA.Version, len(out) > 0
}

var gpuID = regexp.MustCompile(`^GPU-[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)
