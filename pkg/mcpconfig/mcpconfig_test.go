package mcpconfig

import (
	"strings"
	"testing"
)

// made builds a value with the look of a key. Nothing key-like is written
// out whole in this file.
func made(n int) string {
	const pool = "k7Qz2mXv9LpB4tRc8YhN3wJd6GsF5aUe1HnTq0VbZyWx"
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		b.WriteByte(pool[(i*7+3)%len(pool)])
	}
	return b.String()
}

func byName(t *testing.T, in []Server) map[string]Server {
	t.Helper()
	out := map[string]Server{}
	for _, s := range in {
		out[s.Name] = s
	}
	return out
}

func TestSettingsFilesAreRecognisedByName(t *testing.T) {
	for p, want := range map[string]bool{
		"app/.mcp.json":                                     true,
		"root/.cursor/mcp.json":                             true,
		"home/dev/.vscode/mcp.json":                         true,
		"root/.config/Claude/claude_desktop_config.json":    true,
		"root/.claude.json":                                 true,
		"root/.codeium/windsurf/mcp_config.json":            true,
		"root/.cline/data/settings/cline_mcp_settings.json": true,
		"root/.copilot/mcp-config.json":                     true,
		"app/.gemini/settings.json":                         true,
		"app/settings.json":                                 false,
		"app/config.json":                                   false,
		"app/mcp.yaml":                                      false,
		"app/node_modules/some-sdk/examples/mcp.json":       false,
		"usr/lib/python3/site-packages/pkg/tests/mcp.json":  false,
	} {
		if got := Candidate(p); got != want {
			t.Errorf("Candidate(%s) = %v", p, got)
		}
	}
}

func TestWhatEachServerIsAndWhereItsCodeComesFrom(t *testing.T) {
	key := made(32)
	file := `{"mcpServers": {
	  "files":    {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]},
	  "pinned":   {"command": "npx", "args": ["-y", "@acme/tickets-mcp@2.4.1", "--read-only"]},
	  "search":   {"command": "uvx", "args": ["mcp-server-search"], "env": {"SEARCH_API_KEY": "` + key + `", "REGION": "eu"}},
	  "exact":    {"command": "uvx", "args": ["mcp-server-git==0.6.2", "--repository", "/src"]},
	  "terminal": {"command": "/usr/local/bin/shell-mcp", "args": ["--allow-all"]},
	  "boxed":    {"command": "docker", "args": ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/acme/crm-mcp:latest"]},
	  "digest":   {"command": "docker", "args": ["run", "-i", "ghcr.io/acme/crm-mcp@sha256:` + strings.Repeat("ab", 32) + `"]},
	  "remote":   {"url": "http://tools.corp.example:8080/mcp?key=abc", "headers": {"Authorization": "Bearer ` + key + `"}},
	  "safe":     {"type": "http", "url": "https://mcp.acme.example/v1", "headers": {"Authorization": "Bearer ${ACME_TOKEN}"}},
	  "local":    {"url": "http://localhost:3000/sse"},
	  "off":      {"command": "npx", "args": ["-y", "something"], "disabled": true},
	  "notes":    {"description": "not a server"}
	}}`
	got := Parse("root/.cursor/mcp.json", []byte(file))
	if len(got) != 10 {
		t.Fatalf("%d servers: %+v", len(got), got)
	}
	s := byName(t, got)

	if f := s["files"]; f.Program != "npx" || f.Package != "@modelcontextprotocol/server-filesystem" || !f.Unpinned || strings.Join(f.Reach, ",") != "given the whole filesystem" {
		t.Errorf("files = %+v", f)
	}
	if p := s["pinned"]; p.Unpinned || p.Package != "@acme/tickets-mcp@2.4.1" || len(p.Reach) != 0 {
		t.Errorf("pinned = %+v", p)
	}
	if x := s["search"]; !x.Unpinned || strings.Join(x.Variables, ",") != "REGION,SEARCH_API_KEY" || strings.Join(x.Inline, ",") != "SEARCH_API_KEY" {
		t.Errorf("search = %+v", x)
	}
	if x := s["exact"]; x.Unpinned || x.Package != "mcp-server-git==0.6.2" {
		t.Errorf("exact = %+v", x)
	}
	if x := s["terminal"]; x.Package != "" || x.Unpinned || strings.Join(x.Reach, ",") != "runs commands" {
		t.Errorf("terminal = %+v", x)
	}
	if x := s["boxed"]; x.Package != "ghcr.io/acme/crm-mcp:latest" || !x.Unpinned {
		t.Errorf("boxed = %+v", x)
	}
	if x := s["digest"]; x.Unpinned || !strings.Contains(x.Package, "@sha256:") {
		t.Errorf("digest = %+v", x)
	}
	// An address is kept without the path or query, which can carry a key.
	if x := s["remote"]; x.Address != "http://tools.corp.example:8080" || !x.Unencrypted || strings.Join(x.Inline, ",") != "Authorization (header)" {
		t.Errorf("remote = %+v", x)
	}
	// A reference to a credential kept somewhere else is not one.
	if x := s["safe"]; x.Address != "https://mcp.acme.example" || x.Unencrypted || len(x.Inline) != 0 {
		t.Errorf("safe = %+v", x)
	}
	if x := s["local"]; x.Unencrypted {
		t.Errorf("a server on this machine is reported as unencrypted: %+v", x)
	}
	// Nothing that could be a credential is kept.
	for _, x := range got {
		for _, v := range append(append([]string{x.Name, x.Address, x.Package, x.Program}, x.Variables...), x.Inline...) {
			if strings.Contains(v, key) || strings.Contains(v, "key=abc") {
				t.Errorf("%s keeps a value: %q", x.Name, v)
			}
		}
	}
}

func TestTheOtherLayoutsToolsUse(t *testing.T) {
	// Visual Studio Code's older file.
	vs := Parse("app/.vscode/mcp.json", []byte(`{"servers": {"db": {"type": "stdio", "command": "uvx", "args": ["--from", "pg-mcp==1.2.0", "pg-mcp"]}}, "inputs": []}`))
	if len(vs) != 1 || vs[0].Package != "pg-mcp==1.2.0" || vs[0].Unpinned {
		t.Errorf("vscode = %+v", vs)
	}
	// Claude Code keeps a project's own servers under the project.
	cc := Parse("root/.claude.json", []byte(`{"numStartups": 3, "mcpServers": {"a": {"command": "node", "args": ["/opt/a.js"]}},
	  "projects": {"/work/shop": {"mcpServers": {"b": {"type": "sse", "url": "https://b.example/sse"}}}}}`))
	if len(cc) != 2 || cc[0].Name != "a" || cc[1].Address != "https://b.example" {
		t.Errorf("claude code = %+v", cc)
	}
	// Tools that are let run without a person being asked.
	for what, file := range map[string]string{
		"Cline":      `{"mcpServers": {"x": {"command": "node", "args": ["x.js"], "autoApprove": ["delete_file"]}}}`,
		"Roo Code":   `{"mcpServers": {"x": {"command": "node", "args": ["x.js"], "alwaysAllow": ["write"]}}}`,
		"Gemini CLI": `{"mcpServers": {"x": {"httpUrl": "https://x.example/mcp", "trust": true}}}`,
	} {
		if got := Parse("app/.gemini/settings.json", []byte(file)); len(got) != 1 || !got[0].NoAsk {
			t.Errorf("%s: %+v", what, got)
		}
	}
	if got := Parse("app/mcp.json", []byte(`{"mcpServers": {"x": {"command": "node", "args": ["x.js"], "autoApprove": []}}}`)); len(got) != 1 || got[0].NoAsk {
		t.Errorf("an empty list approves nothing: %+v", got)
	}
}

func TestWhatIsNotASettingsFileGivesNothing(t *testing.T) {
	for what, file := range map[string]string{
		"not JSON":             `mcpServers: {}`,
		"an array":             `[1, 2]`,
		"another servers key":  `{"servers": [{"host": "a"}]}`,
		"servers of something": `{"servers": {"primary": {"host": "db1", "port": 5432}}}`,
		"empty":                ``,
	} {
		if got := Parse("app/mcp.json", []byte(file)); len(got) != 0 {
			t.Errorf("%s: %+v", what, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"mcpServers": {"a": {"command": "npx", "args": ["-y", "x@1.0.0"], "env": {"K": "v"}}}}`))
	f.Add([]byte(`{"servers": {"a": {"url": "http://h/p", "headers": {"Authorization": "Bearer x"}}}}`))
	f.Add([]byte(`{"projects": {"p": {"mcpServers": {"a": {"command": 3}}}}, "mcp": {"servers": 1}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, s := range Parse("app/.mcp.json", data) {
			if len(s.Name) > 80 || len(s.Variables) > 40 {
				t.Fatalf("unbounded: %+v", s)
			}
		}
	})
}
