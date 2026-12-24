// Package mcpconfig reads the settings files that tell an AI application
// which Model Context Protocol servers to use.
//
// An MCP server gives a model tools: read these files, query that database,
// run this command. The settings file is therefore a list of what a model
// in this image has been handed. It is read here for what can be told from
// the file alone: what each server is, where its code comes from, and what
// it has been given. Whether a server behaves well is not something a
// settings file says.
//
// Nothing that could be a credential is kept. A server's environment is
// recorded by the names of its variables only.
package mcpconfig

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/contentscan"
)

// MaxBytes is the largest settings file read.
const MaxBytes = 1 << 20

// Server is one MCP server an application is set up to use.
type Server struct {
	// Name is what the settings file calls it.
	Name string `json:"name"`
	// File is the settings file it was found in.
	File string `json:"file"`
	// Program is the program that is started for a server that runs
	// beside the application: npx, uvx, docker, python, node. Empty for a
	// server reached over the network.
	Program string `json:"program,omitempty"`
	// Package is what that program is told to fetch and run, when it is
	// told to fetch something: a package name or an image reference.
	Package string `json:"package,omitempty"`
	// Unpinned is set when what is fetched is not held to one exact
	// version, so what runs can change while the image stays the same.
	Unpinned bool `json:"fetched_without_a_fixed_version,omitempty"`
	// Address is where a server reached over the network is: the scheme
	// and host, without any path or query that could carry a key.
	Address string `json:"address,omitempty"`
	// Unencrypted is set for a network address that is not https and is
	// not this machine.
	Unencrypted bool `json:"unencrypted,omitempty"`
	// Variables are the names of the environment variables and headers
	// the server is given. Never their values.
	Variables []string `json:"given,omitempty"`
	// Inline names the variables and headers whose value is written in
	// the file and reads like a credential, as opposed to a reference to
	// one kept somewhere else.
	Inline []string `json:"credentials_written_in_the_file,omitempty"`
	// NoAsk is set when the settings let this server's tools run without
	// a person being asked first.
	NoAsk bool `json:"tools_run_without_asking,omitempty"`
	// Reach says, in words, what makes this server one to look at twice:
	// "runs commands", "given the whole filesystem".
	Reach []string `json:"reach,omitempty"`
}

// Candidate reports whether a file is named like an MCP settings file. p is
// the path inside the image without a leading slash.
func Candidate(p string) bool {
	base := strings.ToLower(path.Base(p))
	if !strings.HasSuffix(base, ".json") {
		return false
	}
	// Other people's packages carry examples and test files by the same
	// names. They are not what this image is set up to use.
	q := "/" + strings.ToLower(p)
	for _, d := range []string{"/node_modules/", "/site-packages/", "/dist-packages/", "/test/", "/tests/", "/testdata/", "/fixtures/", "/examples/", "/vendor/"} {
		if strings.Contains(q, d) {
			return false
		}
	}
	switch base {
	case "claude_desktop_config.json", ".claude.json":
		return true
	case "settings.json", "settings.local.json":
		// Only where an AI tool keeps them: a settings.json elsewhere is
		// anybody's.
		dir := path.Base(path.Dir(p))
		return dir == ".gemini" || dir == ".claude" || dir == ".qwen"
	}
	return strings.Contains(base, "mcp")
}

type rawServer struct {
	Command   string            `json:"command"`
	Args      []json.RawMessage `json:"args"`
	Env       map[string]any    `json:"env"`
	URL       string            `json:"url"`
	ServerURL string            `json:"serverUrl"`
	HTTPURL   string            `json:"httpUrl"`
	Headers   map[string]any    `json:"headers"`
	Disabled  bool              `json:"disabled"`
	// Each of these lets tools run without a person being asked: a list
	// of tool names in Cline and Roo Code, a switch in Gemini CLI.
	AutoApprove []json.RawMessage `json:"autoApprove"`
	AlwaysAllow []json.RawMessage `json:"alwaysAllow"`
	Trust       bool              `json:"trust"`
}

// Parse reads a settings file and returns the servers it names. A file that
// is not one, or names none, gives nothing.
func Parse(p string, data []byte) []Server {
	if len(data) == 0 || len(data) > MaxBytes {
		return nil
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		// Some editors allow comments in these files. Try once more
		// without the lines that are nothing else.
		if json.Unmarshal(lineComment.ReplaceAll(data, nil), &top) != nil {
			return nil
		}
	}
	var out []Server
	seen := map[string]bool{}
	read := func(raw json.RawMessage) {
		var named map[string]json.RawMessage
		if json.Unmarshal(raw, &named) != nil {
			return
		}
		for name, body := range named {
			var r rawServer
			if json.Unmarshal(body, &r) != nil || r.Disabled || seen[name] || len(out) >= maxServers {
				continue
			}
			addr := firstOf(r.URL, r.ServerURL, r.HTTPURL)
			if r.Command == "" && addr == "" {
				continue // not a server: some other thing called "servers"
			}
			seen[name] = true
			out = append(out, describe(clip(name, 80), p, r, addr))
		}
	}
	// Most tools use "mcpServers". Visual Studio Code's older format uses
	// "servers", and some settings files nest the list under "mcp".
	for _, key := range []string{"mcpServers", "servers"} {
		if raw, ok := top[key]; ok {
			read(raw)
		}
	}
	if raw, ok := top["mcp"]; ok {
		var inner map[string]json.RawMessage
		if json.Unmarshal(raw, &inner) == nil {
			for _, key := range []string{"servers", "mcpServers"} {
				if r, ok := inner[key]; ok {
					read(r)
				}
			}
		}
	}
	// Claude Code keeps servers set up for one project under that project.
	if raw, ok := top["projects"]; ok {
		var projects map[string]map[string]json.RawMessage
		if json.Unmarshal(raw, &projects) == nil {
			for _, proj := range projects {
				if r, ok := proj["mcpServers"]; ok {
					read(r)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// maxServers bounds what one file can add.
const maxServers = 200

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

var (
	lineComment  = regexp.MustCompile(`(?m)^\s*//.*$`)
	authHeader   = regexp.MustCompile(`(?i)^(authorization|proxy-authorization|x-api-key|api-key|x-auth-token)$`)
	exactVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+([.+-][0-9A-Za-z.+-]*)?$`)
	// runsCommands are words in a server's name or package that say it
	// carries out commands or code for a model.
	runsCommands = regexp.MustCompile(`(?i)(^|[^a-z])(shell|terminal|exec|command|commander|bash|code[-_]?interpreter|run[-_]?python|sandbox[-_]?exec)([^a-z]|$)`)
	drivesBrowse = regexp.MustCompile(`(?i)(puppeteer|playwright|browser|selenium|chrome)`)
	filesystem   = regexp.MustCompile(`(?i)(filesystem|file[-_]?system|server-files|fs-server)`)
)

func describe(name, file string, r rawServer, addr string) Server {
	s := Server{Name: name, File: file}
	for k, v := range r.Env {
		s.Variables = append(s.Variables, clip(k, 80))
		if text, ok := v.(string); ok && len(contentscan.Value("", k, text)) > 0 {
			s.Inline = append(s.Inline, clip(k, 80))
		}
	}
	for k, v := range r.Headers {
		s.Variables = append(s.Variables, clip(k, 80)+" (header)")
		text, ok := v.(string)
		if !ok {
			continue
		}
		// A header is a credential by what it is for, whatever its name:
		// "Authorization: Bearer ...". The scheme is not part of the value.
		as := k
		if authHeader.MatchString(k) {
			as = "TOKEN"
			if _, rest, cut := strings.Cut(text, " "); cut {
				text = rest
			}
		}
		if len(contentscan.Value("", as, text)) > 0 {
			s.Inline = append(s.Inline, clip(k, 80)+" (header)")
		}
	}
	sort.Strings(s.Variables)
	sort.Strings(s.Inline)
	if len(s.Variables) > 40 {
		s.Variables = s.Variables[:40]
	}
	s.NoAsk = r.Trust || len(r.AutoApprove) > 0 || len(r.AlwaysAllow) > 0

	if addr != "" {
		if u, err := url.Parse(addr); err == nil && u.Host != "" {
			s.Address = u.Scheme + "://" + u.Host
			host := u.Hostname()
			local := host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.") || !strings.Contains(host, ".")
			s.Unencrypted = u.Scheme == "http" && !local
		}
	}
	var args []string
	for _, a := range r.Args {
		var v string
		if json.Unmarshal(a, &v) == nil {
			args = append(args, v)
		}
	}
	if r.Command != "" {
		s.Program = path.Base(strings.Fields(r.Command + " x")[0])
		s.Package, s.Unpinned = fetched(s.Program, args)
	}

	what := name + " " + s.Program + " " + s.Package
	if runsCommands.MatchString(what) {
		s.Reach = append(s.Reach, "runs commands")
	}
	if drivesBrowse.MatchString(what) {
		s.Reach = append(s.Reach, "drives a web browser")
	}
	if filesystem.MatchString(what) {
		for _, a := range args {
			if a == "/" || a == "~" || a == "/home" || a == "/root" || a == "/etc" || a == "C:\\" {
				s.Reach = append(s.Reach, "given the whole filesystem")
				break
			}
		}
	}
	return s
}

// fetched works out what a launcher is told to download and run, and
// whether it is held to one exact version.
func fetched(program string, args []string) (pkg string, unpinned bool) {
	plain := func(skipValue map[string]bool) []string {
		var out []string
		for i := 0; i < len(args); i++ {
			a := args[i]
			if strings.HasPrefix(a, "-") {
				if skipValue[a] {
					i++
				}
				continue
			}
			out = append(out, a)
		}
		return out
	}
	switch program {
	case "npx", "bunx", "pnpx":
		// npx -y @scope/name@1.2.3; -p names the package explicitly.
		for i, a := range args {
			if (a == "-p" || a == "--package") && i+1 < len(args) {
				return npmPinned(args[i+1])
			}
		}
		if rest := plain(map[string]bool{"-c": true, "--call": true}); len(rest) > 0 {
			return npmPinned(rest[0])
		}
	case "pnpm", "yarn":
		if rest := plain(nil); len(rest) > 1 && (rest[0] == "dlx" || rest[0] == "exec") {
			return npmPinned(rest[1])
		}
	case "uvx", "pipx":
		for i, a := range args {
			if (a == "--from" || a == "--spec") && i+1 < len(args) {
				return pyPinned(args[i+1])
			}
		}
		rest := plain(map[string]bool{"--python": true, "-p": true, "--with": true, "--index-url": true})
		if program == "pipx" && len(rest) > 0 && rest[0] == "run" {
			rest = rest[1:]
		}
		if len(rest) > 0 {
			return pyPinned(rest[0])
		}
	case "uv":
		// uv run / uv tool run: runs what is installed or fetches it.
		if rest := plain(map[string]bool{"--directory": true, "--with": true, "--python": true, "--from": true}); len(rest) > 2 && rest[0] == "tool" && rest[1] == "run" {
			return pyPinned(rest[2])
		}
	case "docker", "podman", "nerdctl":
		rest := plain(map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "--mount": true, "-p": true, "--publish": true, "--name": true, "--network": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--entrypoint": true, "--env-file": true, "-l": true, "--label": true})
		if len(rest) > 1 && rest[0] == "run" {
			image := rest[1]
			if strings.Contains(image, "@sha256:") {
				return image, false
			}
			return image, true // a tag can be moved; only a digest cannot
		}
	}
	return "", false
}

func npmPinned(spec string) (string, bool) {
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.Contains(spec, "://") {
		return "", false // a file in the image, or an address: not a registry package
	}
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return spec, true
	}
	return spec, !exactVersion.MatchString(spec[at+1:])
}

func pyPinned(spec string) (string, bool) {
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.Contains(spec, "://") {
		return "", false
	}
	for _, sep := range []string{"==", "@"} {
		if name, v, ok := strings.Cut(spec, sep); ok && name != "" {
			return spec, !exactVersion.MatchString(v)
		}
	}
	return spec, true
}
