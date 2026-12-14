package report

import (
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/radmike78/scanner/pkg/control"
)

type planInput struct {
	Schema   string       `json:"schema"`
	Snapshot string       `json:"snapshot_sha256"`
	System   string       `json:"system_id"`
	Asset    string       `json:"asset"`
	Actions  []planAction `json:"actions"`
}
type planAction struct {
	ID        string    `json:"uuid"`
	Framework string    `json:"framework"`
	Control   string    `json:"control"`
	Owner     string    `json:"owner"`
	Action    string    `json:"action"`
	Due       time.Time `json:"due"`
}

// Limit free text in OSCAL markup fields to plain single-line recommendations.
var planText = regexp.MustCompile(`^[[:alnum:]][[:alnum:] ,.'()-]{0,254}[[:alnum:].)]$`)
var planLabel = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$`)

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func needsPlan(c ControlEvidence, at time.Time) bool {
	switch c.Method {
	case "manual", "automated":
		return c.Result != "pass"
	case "missing", "independent_review":
		return true
	case "assessment":
		return c.Result == "not-satisfied"
	case "exception":
		end, _ := time.Parse(time.DateOnly, c.Until)
		return !at.Before(end.AddDate(0, 0, 1))
	case "oval":
		return c.Result == "error" || c.Result == "not evaluated" || c.Result == "unknown"
	}
	return false
}

// ExportPOAM produces a single-subject review draft. The input must account
// for every unresolved control in this profile. No owner approval is inferred.
func ExportPOAM(base, plan io.Reader, now time.Time) ([]byte, error) {
	s, pin, err := readSnapshot(base, false)
	if err != nil || now.IsZero() || s.Captured.After(now) {
		return nil, control.Invalid
	}
	if _, err = s.assess(""); err != nil {
		return nil, err
	}
	raw, err := boundedRead(plan, 256<<10)
	var p planInput
	if err != nil || checkComplexity(raw) != nil || json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil ||
		p.Schema != "krino.poam/v1" || p.Snapshot != pin || !planLabel.MatchString(p.System) || len(p.Actions) < 1 || len(p.Actions) > 256 {
		return nil, control.Invalid
	}
	need := map[[2]string]ControlEvidence{}
	for _, asset := range s.Assets {
		if asset.ID == p.Asset && asset.Posture != nil {
			for _, c := range asset.Posture.Controls {
				if needsPlan(c, now) {
					need[[2]string{c.Framework, c.ID}] = c
				}
			}
		}
	}
	if len(need) != len(p.Actions) {
		return nil, control.Invalid
	}
	type obj = map[string]any
	props := func(name, value string) obj { return obj{"ns": "urn:krino:poam:v1", "name": name, "value": value} }
	var observations, risks, items []obj
	for _, a := range p.Actions {
		key := [2]string{a.Framework, a.Control}
		c, ok := need[key]
		if !ok || a.ID == p.Asset || !planText.MatchString(a.Action) || !planLabel.MatchString(a.Owner) ||
			a.Due.IsZero() || a.Due.Before(s.Captured) || a.Due.UTC().Year() > 9999 {
			return nil, control.Invalid
		}
		delete(need, key)
		obs, risk := newUUID(), newUUID()
		links := []obj{{"observation-uuid": obs}}
		fields := []obj{props("framework", c.Framework), props("control-id", c.ID), props("method", c.Method), props("snapshot-sha256", pin)}
		if c.Result != "" {
			fields = append(fields, props("result", c.Result))
		}
		if c.Digest != "" {
			fields = append(fields, props("evidence-sha256", c.Digest))
		}
		if c.Until != "" {
			fields = append(fields, props("exception-through", c.Until))
		}
		observations = append(observations, obj{
			"uuid": obs, "description": "Review of submitted control evidence at snapshot capture.",
			"methods": []string{"EXAMINE"}, "collected": s.Captured.UTC(), "props": fields,
			"subjects": []obj{{"subject-uuid": p.Asset, "type": "inventory-item"}},
		})
		task := obj{
			"uuid": newUUID(), "type": "milestone", "title": "Submit remediation evidence for review",
			"timing": obj{"on-date": obj{"date": a.Due.UTC()}},
			"props":  []obj{props("proposed-owner", a.Owner)},
		}
		response := obj{
			"uuid": newUUID(), "lifecycle": "recommendation", "title": "Proposed follow-up",
			"description": a.Action, "tasks": []obj{task},
		}
		risks = append(risks, obj{
			"uuid": risk, "title": "Open control review", "description": "Evidence requires follow-up.",
			"statement": "Control effectiveness remains uncertain until independently reviewed.",
			"status":    "open", "deadline": a.Due.UTC(), "remediations": []obj{response}, "related-observations": links,
		})
		items = append(items, obj{
			"uuid": a.ID, "title": "Review " + c.Framework + " evidence", "description": a.Action,
			"props":                []obj{props("control-id", c.ID), props("proposed-owner", a.Owner)},
			"related-observations": links, "related-risks": []obj{{"risk-uuid": risk}},
		})
	}
	doc := obj{
		"uuid": newUUID(),
		"metadata": obj{
			"title": "Draft control follow-up for independent review", "last-modified": now.UTC(),
			"version": "1", "oscal-version": "1.1.3",
		},
		"system-id": obj{"id": p.System},
		"local-definitions": obj{"inventory-items": []obj{{
			"uuid": p.Asset, "description": "Inventory subject from the referenced snapshot.",
		}}},
		"observations": observations, "risks": risks, "poam-items": items,
	}
	data, err := json.Marshal(obj{"plan-of-action-and-milestones": doc}, json.Deterministic(true))
	if err != nil {
		return nil, control.Invalid
	}
	// Apply the same UUID, uniqueness and reference checks as the intake path.
	if _, err := control.ParseOSCAL(data, "poam", p.Asset); err != nil {
		return nil, err
	}
	return data, nil
}
