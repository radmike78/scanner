package explain

import (
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/mcpconfig"
)

// MCPServer is one Model Context Protocol server an image sets up for a
// model to use, for a reader.
type MCPServer struct {
	Name string `json:"name"`
	// How says how it is started or reached, in a few words.
	How string `json:"how_it_is_started"`
	// Notes are what stands out about it. Empty when nothing does.
	Notes []string `json:"notes,omitempty"`
	File  string   `json:"settings_file"`
}

// The guidance each check comes from. The titles are the documents' own:
// the Coalition for Secure AI's "Model Context Protocol (MCP) Security"
// (its threat categories MCP-T1 to MCP-T12), the "OWASP Top 10 for Agentic
// Applications 2026" (ASI01 to ASI10), and the "Local Server Security"
// guide in the Model Context Protocol's own documentation.
const (
	mcpReachGuide  = "Coalition for Secure AI, Model Context Protocol Security: Missing or Improper Access Control (MCP-T2), Trust Boundary and Privilege Design Failures (MCP-T9). OWASP Top 10 for Agentic Applications 2026: Tool Misuse and Exploitation (ASI02), Unexpected Code Execution (ASI05). Model Context Protocol documentation, Local Server Security: grant the narrowest access that works"
	mcpSupplyGuide = "Coalition for Secure AI, Model Context Protocol Security: Supply Chain and Lifecycle Security Failures (MCP-T11). OWASP Top 10 for Agentic Applications 2026: Agentic Supply Chain Vulnerabilities (ASI04). Model Context Protocol documentation, Local Server Security: pin the version"
	mcpWireGuide   = "Coalition for Secure AI, Model Context Protocol Security: Session and Transport Security Failures (MCP-T7)"
	mcpKeyGuide    = "Coalition for Secure AI, Model Context Protocol Security: Improper Authentication and Identity Management (MCP-T1), Inadequate Data Protection and Confidentiality Controls (MCP-T5). OWASP Top 10 for Agentic Applications 2026: Identity and Privilege Abuse (ASI03). Model Context Protocol documentation, Local Server Security: keep long-lived secrets out of plain-text settings"
)

// mcpReview describes the MCP servers an image sets up, and adds what a
// reviewer should know about them to the security review. Each finding is
// given twice: with the servers' names, and without, for when names are
// not to leave the machine.
func mcpReview(servers []mcpconfig.Server, add func(layer, title string, st AIStatus, finding, unnamed, do, guidance string)) []MCPServer {
	if len(servers) == 0 {
		return nil
	}
	n := len(servers)
	var views []MCPServer
	var all, fetched, unpinned, remote, plain, inline, noAsk []string
	reach := map[string][]string{}
	for _, s := range servers {
		v := MCPServer{Name: s.Name, File: s.File}
		switch {
		case s.Address != "":
			v.How = "Reached over the network at " + s.Address
			remote = append(remote, s.Name)
		case s.Package != "":
			v.How = "Downloaded and started with " + s.Program + ": " + s.Package
			fetched = append(fetched, s.Name)
		default:
			v.How = "A program in the image, started with " + s.Program
		}
		if s.Unpinned {
			unpinned = append(unpinned, s.Name)
			v.Notes = append(v.Notes, "Not held to a fixed version")
		}
		if s.Unencrypted {
			plain = append(plain, s.Name)
			v.Notes = append(v.Notes, "Not encrypted")
		}
		if len(s.Inline) > 0 {
			inline = append(inline, s.Name+" ("+strings.Join(s.Inline, ", ")+")")
			v.Notes = append(v.Notes, "A credential is written in its settings")
		}
		for _, r := range s.Reach {
			reach[r] = append(reach[r], s.Name)
			v.Notes = append(v.Notes, upperFirst(r))
		}
		if s.NoAsk {
			noAsk = append(noAsk, s.Name)
			v.Notes = append(v.Notes, "Its tools run without a person being asked")
		}
		all = append(all, s.Name)
		views = append(views, v)
	}
	sort.SliceStable(views, func(i, j int) bool { return len(views[i].Notes) > len(views[j].Notes) })

	// What a model can do through them.
	sets := "This image sets up " + plural(n, "MCP server", "MCP servers") + " for a model to use"
	var said, saidUnnamed []string
	for _, r := range []struct{ key, one, many string }{
		{"runs commands", "runs commands", "run commands"},
		{"given the whole filesystem", "is given the whole filesystem", "are given the whole filesystem"},
		{"drives a web browser", "drives a web browser", "drive a web browser"},
	} {
		if who := reach[r.key]; len(who) > 0 {
			said = append(said, fmt.Sprintf("%s %s.", sample(who, 3), map[bool]string{true: r.one, false: r.many}[len(who) == 1]))
			saidUnnamed = append(saidUnnamed, fmt.Sprintf("%d %s.", len(who), map[bool]string{true: r.one, false: r.many}[len(who) == 1]))
		}
	}
	if len(noAsk) > 0 {
		said = append(said, fmt.Sprintf("The settings let the tools of %s run without a person being asked.", sample(noAsk, 3)))
		saidUnnamed = append(saidUnnamed, fmt.Sprintf("The settings let the tools of %d run without a person being asked.", len(noAsk)))
	}
	const least = "Give each server the least that works: one directory, not the whole filesystem, and no way to run commands unless that is its job, and then inside a sandbox. Have a person approve anything that cannot be undone. A server's tools are whatever its code says they are, so this file is where the limit has to be set."
	if len(said) > 0 {
		add(layerTools, "MCP servers a model is given", AIAttention,
			sets+": "+sample(all, 6)+". "+strings.Join(said, " "), sets+". "+strings.Join(saidUnnamed, " "), least, mcpReachGuide)
	} else {
		add(layerTools, "MCP servers a model is given", AIUnknown,
			sets+": "+sample(all, 6)+". The settings do not say what each one's tools can do.", sets+". The settings do not say what each one's tools can do.",
			"List the tools each server offers and what each can change. "+least, mcpReachGuide)
	}

	// Where their code comes from.
	const pin = "Hold each to one exact version, or a container image to its digest. Better, install the server in the image when it is built, so that it is scanned with everything else and cannot change afterwards."
	switch {
	case len(unpinned) > 0:
		f := fmt.Sprintf("%s downloaded when the application starts, without a fixed version", plural(len(unpinned), "MCP server is", "MCP servers are"))
		why := ". What runs can change while this image stays the same, and Krino has not scanned it."
		add(layerSupply, "Where MCP server code comes from", AIAttention, f+": "+sample(unpinned, 4)+why, f+why, pin, mcpSupplyGuide)
	case len(fetched) > 0:
		f := upperFirst(allOf(len(fetched), "the MCP server that is downloaded at start is", "MCP servers that are downloaded at start are")) + " held to one exact version."
		add(layerSupply, "Where MCP server code comes from", AIPresent, f, f,
			"A fixed version of a package does not fix the versions of what that package depends on, and Krino has not scanned code that is downloaded later. Installing the server in the image when it is built closes both gaps.", mcpSupplyGuide)
	}

	// How the ones on the network are reached.
	if len(plain) > 0 {
		f := fmt.Sprintf("%s reached over plain http", plural(len(plain), "MCP server is", "MCP servers are"))
		why := ". Anyone on the network in between can read what the model sends and change what it is told."
		add(layerTools, "Connections to MCP servers", AIAttention, f+": "+sample(plain, 4)+why, f+why,
			"Use https, and check that the address is the server you mean to trust.", mcpWireGuide)
	} else if len(remote) > 0 {
		f := upperFirst(allOf(len(remote), "the MCP server reached over the network is", "MCP servers reached over the network are")) + " reached over https, or on this machine."
		add(layerTools, "Connections to MCP servers", AIInPlace, f, f, "", mcpWireGuide)
	}

	// Credentials written into the settings.
	if len(inline) > 0 {
		f := fmt.Sprintf("The settings for %s hold a credential, written in the file", plural(len(inline), "MCP server", "MCP servers"))
		why := ". Everyone who can pull this image can read it."
		add(layerTools, "Credentials in MCP settings", AIAttention, f+": "+sample(inline, 4)+why, f+why,
			"Replace the credential where it was issued. Then give the new one to the application when it starts, from its environment or a secret store, and have the settings refer to it by name.", mcpKeyGuide)
	}
	return views
}
