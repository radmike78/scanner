package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// InfrastructureSnapshot projects authorized exports without retaining
// environment variables, command arguments, labels, users or paths.
func InfrastructureSnapshot(data []byte, format, asset, app, version string, at time.Time) ([]byte, error) {
	if len(data) > maxSnapshotBytes || checkComplexity(data) != nil {
		return nil, invalidPractice
	}
	values := map[string]string{}
	c := &Configuration{Values: values}
	kind := "vsphere"
	switch format {
	case "vsphere":
		var fields struct {
			HA *struct {
				Enabled   *bool `json:"enabled"`
				Admission *bool `json:"admissionControlEnabled"`
			} `json:"dasConfig"`
			Tools string `json:"toolsVersionStatus2"`
		}
		if major(version) < 0 || json.Unmarshal(data, &fields, json.RejectUnknownMembers(true)) != nil || fields.HA == nil && fields.Tools == "" {
			return nil, invalidPractice
		}
		c.Version = version
		if h := fields.HA; h != nil {
			if h.Enabled != nil {
				values["ha_enabled"] = strconv.FormatBool(*h.Enabled)
			}
			if h.Admission != nil {
				values["admission_control"] = strconv.FormatBool(*h.Admission)
			}
		}
		switch fields.Tools {
		case "":
		case "guestToolsCurrent", "guestToolsSupportedOld", "guestToolsSupportedNew":
			values["tools_managed"], values["tools_incompatible"] = "true", "false"
		case "guestToolsBlacklisted", "guestToolsTooNew", "guestToolsTooOld":
			values["tools_managed"], values["tools_incompatible"] = "true", "true"
		case "guestToolsUnmanaged", "guestToolsNotInstalled":
			values["tools_managed"] = "false"
		default:
			values["tools_managed"] = "manual"
		}
	case "oci-layout":
		// A browser projection is imported evidence. The worker never receives
		// the directory or attests that it performed a vulnerability scan.
		var layout struct {
			OS       string `json:"os"`
			Arch     string `json:"architecture"`
			Variant  string `json:"variant,omitempty"`
			Manifest string `json:"manifest"`
			Config   string `json:"config"`
			Identity string `json:"identity"`
		}
		valid := func(d string) bool {
			hash, ok := strings.CutPrefix(d, "sha256:")
			return ok && sourceHash.MatchString(hash) && hash != strings.Repeat("0", 64)
		}
		if json.Unmarshal(data, &layout, json.RejectUnknownMembers(true)) != nil || layout.Manifest != asset || !valid(asset) || !valid(layout.Config) || layout.Config == asset || layout.OS != "linux" || !engineName.MatchString(layout.Arch) || (layout.Variant != "" && !engineName.MatchString(layout.Variant)) {
			return nil, invalidPractice
		}
		c.Architecture = layout.Arch
		values["linux_image"] = "true"
		switch layout.Identity {
		case "unknown":
		case "root", "nonroot":
			values["default_root"] = strconv.FormatBool(layout.Identity == "root")
		case "manual":
			values["default_root"] = "manual"
		default:
			return nil, invalidPractice
		}
		asset += " linux/" + layout.Arch
		if layout.Variant != "" {
			asset += "/" + layout.Variant
		}
		names := []string{"krino", "trivy", "grype", "clair"}
		w := workload{ID: asset, App: app, Kind: "oci_image", Configuration: c, Expected: names}
		for _, name := range names {
			w.Runs = append(w.Runs, run{Engine: name, Status: "unavailable"})
		}
		return encodeEnriched(&snapshot{Schema: "krino.snapshot/v1", Captured: at, Assets: []workload{w}})
	case "oci-config":
		kind = "oci_image"
		var image struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Config       *struct {
				User *string `json:"User"`
			} `json:"config"`
		}
		if json.Unmarshal(data, &image) != nil || !engineName.MatchString(image.OS) || !engineName.MatchString(image.Architecture) {
			return nil, invalidPractice
		}
		c.Architecture = image.Architecture
		values["linux_image"] = strconv.FormatBool(image.OS == "linux")
		if image.Config != nil && image.Config.User != nil {
			user, _, _ := strings.Cut(*image.Config.User, ":")
			switch user {
			case "", "root":
				values["default_root"] = "true"
			default:
				id, err := strconv.ParseUint(user, 10, 32)
				if err != nil || id >= 4294967295 || strconv.FormatUint(id, 10) != user {
					values["default_root"] = "manual"
				} else {
					values["default_root"] = strconv.FormatBool(id == 0)
				}
			}
		}
	default:
		return nil, invalidPractice
	}
	source := fmt.Sprintf("%x", sha256.Sum256(data))
	return encodeEnriched(&snapshot{Schema: "krino.snapshot/v1", Captured: at, Assets: []workload{{ID: asset, App: app, Kind: kind, Configuration: c, Expected: []string{"vulnerability-assessment"}, Runs: []run{{Engine: "vulnerability-assessment", Status: "not_selected", SourceHash: source}}}}})
}
