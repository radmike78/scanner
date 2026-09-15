package assistant

// The tool surface below is what an assistant calls when the answer is not in
// its pack: at fleet scale a single context pack cannot hold the estate, so the
// model queries instead. Every tool is read-only and scoped to the caller's
// RBAC — the assistant runs as the user asking, never as the control plane, so
// it cannot become a way to read findings the user could not otherwise see.
//
// The definitions are transport-neutral JSON Schema, which is what both the
// Model Context Protocol and the major model APIs take, so one definition
// serves an MCP server, a hosted chat endpoint and a local CLI.

// Tool is a read-only capability offered to the assistant.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
	// Mutating is always false today. It exists so that a future write tool
	// (filing an exception, opening a ticket) has to declare itself, and so the
	// server can refuse mutations from an assistant session by default.
	Mutating bool `json:"mutating"`
}

func str(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// Tools returns the assistant's capability set.
func Tools() []Tool {
	return []Tool{
		{
			Name: "list_findings",
			Description: "List findings, highest-ranked first. Filter by asset, namespace, action bucket " +
				"(act_now, schedule, monitor, suppressed), package name or rule id. Returns the same records " +
				"the scanner computed, including the score factors and the reasoning behind each ranking.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id":  str("restrict to one asset"),
					"namespace": str("restrict to one Kubernetes namespace"),
					"action":    str("act_now, schedule, monitor or suppressed"),
					"package":   str("package name"),
					"rule_id":   str("CVE or rule identifier"),
					"limit":     map[string]any{"type": "integer", "description": "max records, default 50"},
				},
			},
		},
		{
			Name: "explain_finding",
			Description: "Return one finding in full: score factors and weights, runtime evidence with " +
				"timestamps, vendor VEX statement and its source document, engine agreement and how any " +
				"disagreement was adjudicated, and the remediation options the scanner identified.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"finding_id": str("finding id or key")},
				"required":   []string{"finding_id"},
			},
		},
		{
			Name: "asset_inventory",
			Description: "Return an asset's packages, where each came from (image layer, runtime drift, " +
				"guest filesystem, Windows servicing state), and its deployment context: namespace, " +
				"workload, exposure, privilege.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"asset_id": str("asset id"), "origin": str("image, drift or guest")},
				"required":   []string{"asset_id"},
			},
		},
		{
			Name: "runtime_evidence",
			Description: "Return what the agent observed for an asset or package: processes executed, " +
				"libraries loaded, listening sockets, egress, plus the observation window and whether the " +
				"agent dropped events during it. Absence of evidence in a lossy or short window proves nothing.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"asset_id": str("asset id"), "package": str("package name")},
				"required":   []string{"asset_id"},
			},
		},
		{
			Name: "drift_report",
			Description: "Return packages and files present in a running asset but absent from the image " +
				"it was built from. These have no image-rebuild remediation.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"asset_id": str("asset id"), "namespace": str("namespace")},
			},
		},
		{
			Name: "remediation_options",
			Description: "Return the concrete remediation paths for a finding: the fixed version and the " +
				"base image or update that carries it, whether a rebuild or a runtime change is required, " +
				"and what the vendor has said when no fix exists. Does not apply changes.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"finding_id": str("finding id or key")},
				"required":   []string{"finding_id"},
			},
		},
		{
			Name: "compare_scan",
			Description: "Compare two scans of the same asset and return what changed: findings added, " +
				"findings resolved, packages added at runtime, and score changes with their causes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id": str("asset id"),
					"from":     str("earlier scan id or timestamp"),
					"to":       str("later scan id or timestamp"),
				},
				"required": []string{"asset_id"},
			},
		},
	}
}
