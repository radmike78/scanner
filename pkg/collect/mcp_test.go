package collect

import (
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// The settings that say which tools a model is given are read from where
// each AI tool keeps them. The image as it ends up is what counts: a file
// a later layer replaced or removed sets nothing up.
func TestMCPServersAreReadFromSettingsFiles(t *testing.T) {
	key := fake("", 32)
	v, err := walk([]v1.Layer{
		layer(t, map[string]string{
			"app/.mcp.json":               `{"mcpServers": {"old": {"command": "npx", "args": ["-y", "old-server"]}}}`,
			"root/.cursor/mcp.json":       `{"mcpServers": {"gone": {"command": "npx", "args": ["-y", "gone-server"]}}}`,
			"app/.vscode/mcp.json":        `{"servers": {"search": {"command": "uvx", "args": ["mcp-server-search"], "env": {"SEARCH_API_KEY": "` + key + `"}}}}`,
			"app/settings.json":           `{"mcpServers": {"not-read": {"command": "npx", "args": ["x"]}}}`,
			"app/node_modules/x/mcp.json": `{"mcpServers": {"example": {"command": "npx", "args": ["x"]}}}`,
		}),
		layer(t, map[string]string{
			"app/.mcp.json":             `{"mcpServers": {"files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/"]}}}`,
			"root/.cursor/.wh.mcp.json": "",
		}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	f := v.facts()
	var got []string
	for _, s := range f.MCP {
		got = append(got, s.File+" "+s.Name)
	}
	if want := "/app/.mcp.json files; /app/.vscode/mcp.json search"; strings.Join(got, "; ") != want {
		t.Fatalf("\n got %s\nwant %s", strings.Join(got, "; "), want)
	}
	if s := f.MCP[0]; s.Unpinned || strings.Join(s.Reach, ",") != "given the whole filesystem" {
		t.Errorf("files = %+v", s)
	}
	if s := f.MCP[1]; !s.Unpinned || strings.Join(s.Inline, ",") != "SEARCH_API_KEY" {
		t.Errorf("search = %+v", s)
	}
	// The key written in the settings file is also a credential left in
	// the image, and is reported as one.
	if got := where(f.Secrets); got != "/app/.vscode/mcp.json password-in-settings" {
		t.Errorf("secrets = %s", got)
	}
}
