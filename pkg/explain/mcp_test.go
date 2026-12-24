package explain

import (
	"bytes"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/mcpconfig"
	"github.com/radmike78/scanner/pkg/modelfile"
)

func withServers(servers ...mcpconfig.Server) func(*asset.Asset) {
	return func(a *asset.Asset) {
		a.Packages = append(a.Packages, asset.Package{Name: "langchain_core", Version: "0.2.1", Type: "python"})
		a.Facts.MCP = servers
	}
}

func check(t *testing.T, w AIWorkload, title string) AICheck {
	t.Helper()
	for _, c := range w.Review {
		if c.Title == title {
			return c
		}
	}
	t.Fatalf("no check titled %q in %+v", title, w.Review)
	return AICheck{}
}

func TestMCPServersAreReviewed(t *testing.T) {
	r := buildOn(t, withServers(
		mcpconfig.Server{Name: "files", File: "/app/.mcp.json", Program: "npx", Package: "@modelcontextprotocol/server-filesystem", Unpinned: true, Reach: []string{"given the whole filesystem"}},
		mcpconfig.Server{Name: "terminal", File: "/app/.mcp.json", Program: "shell-mcp", Reach: []string{"runs commands"}, NoAsk: true},
		mcpconfig.Server{Name: "search", File: "/app/.mcp.json", Program: "uvx", Package: "mcp-server-search==1.4.0", Variables: []string{"SEARCH_API_KEY"}, Inline: []string{"SEARCH_API_KEY"}},
		mcpconfig.Server{Name: "crm", File: "/root/.cursor/mcp.json", Address: "http://tools.corp.example:8080", Unencrypted: true},
	))
	if len(r.AI) != 1 {
		t.Fatalf("AI = %+v", r.AI)
	}
	w := r.AI[0]
	if !strings.Contains(w.What, "Its settings give a model 4 MCP servers to use.") {
		t.Errorf("what = %q", w.What)
	}
	given := check(t, w, "MCP servers a model is given")
	if given.Status != AIAttention {
		t.Errorf("status = %s", given.Status)
	}
	for _, must := range []string{"sets up 4 MCP servers", "terminal runs commands.", "files is given the whole filesystem.", "let the tools of terminal run without a person being asked"} {
		if !strings.Contains(given.Finding, must) {
			t.Errorf("finding %q is missing %q", given.Finding, must)
		}
	}
	// With names kept on the machine, the finding still says what matters.
	if strings.Contains(given.unnamed, "terminal") || !strings.Contains(given.unnamed, "1 runs commands.") {
		t.Errorf("unnamed = %q", given.unnamed)
	}
	if c := check(t, w, "Where MCP server code comes from"); c.Status != AIAttention || !strings.Contains(c.Finding, "1 MCP server is downloaded when the application starts, without a fixed version: files.") {
		t.Errorf("supply = %+v", c)
	}
	if c := check(t, w, "Connections to MCP servers"); c.Status != AIAttention || !strings.Contains(c.Finding, "reached over plain http: crm.") {
		t.Errorf("wire = %+v", c)
	}
	if c := check(t, w, "Credentials in MCP settings"); c.Status != AIAttention || !strings.Contains(c.Finding, "search (SEARCH_API_KEY)") {
		t.Errorf("key = %+v", c)
	}
	// The guidance is named as the documents title it.
	for _, must := range []string{"Model Context Protocol Security", "(MCP-T11)", "OWASP Top 10 for Agentic Applications 2026", "(ASI04)"} {
		if !strings.Contains(check(t, w, "Where MCP server code comes from").Guidance, must) {
			t.Errorf("guidance is missing %q", must)
		}
	}
	// The servers are listed, the ones with most to say first.
	if len(w.Servers) != 4 || w.Servers[0].Name != "files" || w.Servers[1].How != "A program in the image, started with shell-mcp" || w.Servers[3].Name != "crm" {
		t.Errorf("servers = %+v", w.Servers)
	}
	var page bytes.Buffer
	if err := WriteHTML(&page, r, 0); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{"MCP servers a model is given (4)", "Reached over the network at http://tools.corp.example:8080", "Not held to a fixed version"} {
		if !strings.Contains(page.String(), must) {
			t.Errorf("the page is missing %q", must)
		}
	}
}

func TestMCPServersWithNothingWrongAreStillListed(t *testing.T) {
	r := buildOn(t, withServers(
		mcpconfig.Server{Name: "tickets", File: "/app/.mcp.json", Program: "npx", Package: "@acme/tickets-mcp@2.4.1"},
		mcpconfig.Server{Name: "docs", File: "/app/.mcp.json", Address: "https://mcp.acme.example"},
	))
	w := r.AI[0]
	if c := check(t, w, "MCP servers a model is given"); c.Status != AIUnknown || !strings.Contains(c.Finding, "do not say what each one's tools can do") {
		t.Errorf("given = %+v", c)
	}
	if c := check(t, w, "Where MCP server code comes from"); c.Status != AIPresent || !strings.Contains(c.Do, "does not fix the versions of what that package depends on") {
		t.Errorf("supply = %+v", c)
	}
	if c := check(t, w, "Connections to MCP servers"); c.Status != AIInPlace {
		t.Errorf("wire = %+v", c)
	}
	for _, c := range w.Review {
		if c.Title == "Credentials in MCP settings" {
			t.Errorf("a credential check with no credential: %+v", c)
		}
	}
}

// An image with nothing in it but an AI tool's settings is still one whose
// model has been handed tools.
func TestSettingsAloneMakeAnImageAnAIWorkload(t *testing.T) {
	r := buildOn(t, func(a *asset.Asset) {
		a.Facts.MCP = []mcpconfig.Server{{Name: "files", File: "/root/.claude.json", Program: "npx", Package: "some-server", Unpinned: true}}
	})
	if len(r.AI) != 1 || !strings.HasPrefix(r.AI[0].What, "This image holds the settings of an AI application") {
		t.Fatalf("AI = %+v", r.AI)
	}
}

func TestModelFilesThatWereNotReadAreCounted(t *testing.T) {
	r := buildOn(t, func(a *asset.Asset) {
		a.Packages = append(a.Packages, asset.Package{Name: "torch", Version: "2.1.0", Type: "python"})
		a.Facts.Models = []modelfile.File{
			{Path: "models/a.pt", Size: 9 << 30, Format: "PyTorch model (pickle)", Risk: modelfile.CanRunCode, Note: "It is too large for Krino to read."},
			{Path: "models/b.pkl", Size: 2048, Format: "Python pickle", Risk: modelfile.CanRunCode, Inspected: true},
			{Path: "models/c.safetensors", Size: 1 << 20, Format: "safetensors", Risk: modelfile.DataOnly},
		}
	})
	if r.Counts.UnreadModels != 1 || r.AI[0].NotRead != 1 {
		t.Errorf("unread = %d, %d", r.Counts.UnreadModels, r.AI[0].NotRead)
	}
}
