package apptrial

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"github.com/radmike78/scanner/pkg/kube"
)

type phase struct {
	Passed       *bool  `json:"passed"`
	Transactions int    `json:"transactions"`
	Lock         string `json:"lock_sha256"`
	Artifact     string `json:"artifact_sha256"`
	Jar          string `json:"jar_sha256"`
}
type result struct {
	Schema      string                    `json:"schema"`
	Scenario    string                    `json:"scenario"`
	Disposition string                    `json:"disposition"`
	Release     *bool                     `json:"release_authorized"`
	Independent *bool                     `json:"independently_qualified"`
	Phases      map[string]jsontext.Value `json:"phases"`
}

func validResult(data []byte, example string) bool {
	if len(data) == 0 || len(data) > 160<<10 {
		return false
	}
	var r result
	want := 4
	if example == "kubernetes" {
		var capture struct {
			Receipt jsontext.Value `json:"receipt"`
			Key     []byte         `json:"key"`
		}
		if json.Unmarshal(data, &capture, json.RejectUnknownMembers(true)) != nil {
			return false
		}
		observation, err := kube.VerifyRollout(capture.Receipt, capture.Key)
		return err == nil && observation.Tenant == "local" && observation.State == "passed-recovered"
	}
	broken := example == "regression" || example == "python-regression"
	if example == "java" {
		var signed struct {
			Report jsontext.Value `json:"report"`
		}
		var checks struct {
			Release  *bool  `json:"release"`
			Security string `json:"security"`
		}
		if json.Unmarshal(data, &signed) != nil || json.Unmarshal(signed.Report, &r) != nil || r.Schema != "krino.java-trial/v1" || json.Unmarshal(signed.Report, &checks) != nil || checks.Release == nil || *checks.Release || checks.Security != "unverified" {
			return false
		}
		want = 5
	} else {
		schema := "krino.node-trial/v1"
		if example == "python" || example == "python-regression" {
			schema = "krino.pep621-trial/v1"
		}
		scenario, state := "candidate", "held"
		if broken {
			scenario, state = "regression", "quarantined"
		}
		if json.Unmarshal(data, &r) != nil || r.Schema != schema || r.Scenario != scenario || r.Disposition != state || r.Release == nil || *r.Release || r.Independent == nil || *r.Independent {
			return false
		}
	}
	if len(r.Phases) != want || !bytes.Equal(r.Phases["original"], r.Phases["recovery"]) || !bytes.Equal(r.Phases["candidate"], r.Phases["restart"]) {
		return false
	}
	var original phase
	for _, name := range []string{"original", "candidate", "negative"} {
		if name == "negative" && example != "java" {
			continue
		}
		var p phase
		if json.Unmarshal(r.Phases[name], &p) != nil || p.Passed == nil || p.Transactions != 4 || !hex.MatchString(p.Lock) {
			return false
		}
		if example == "java" {
			p.Artifact = p.Jar
		}
		if !hex.MatchString(p.Artifact) || *p.Passed != (name == "original" || name == "candidate" && !broken) {
			return false
		}
		if name == "original" {
			original = p
		} else if original.Lock == p.Lock || original.Artifact == p.Artifact {
			return false
		}
	}
	return true
}
