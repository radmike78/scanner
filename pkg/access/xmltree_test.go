package access

import (
	"bytes"
	"sort"
	"strings"
)

// Krino's own writer of exclusive canonical XML. It is used by the tests
// only: the statements they sign are written out by this, and checked by
// the signature library the console uses. Two writers that did not come
// from the same hands have to agree before a test passes.

var (
	textEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	attrEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
)

// canonical writes the element out in exclusive canonical form, without
// comments. skip is left out, which is how a signature inside what it signs
// is removed before checking it. inclusive lists prefixes the signer asked
// to have carried even where unused.
func (n *xnode) canonical(skip *xnode, inclusive []string) []byte {
	var b bytes.Buffer
	n.write(&b, map[string]string{}, skip, inclusive)
	return b.Bytes()
}

func (n *xnode) write(b *bytes.Buffer, rendered map[string]string, skip *xnode, inclusive []string) {
	// A namespace is written where it is first used in what is written
	// out, and nowhere else.
	used := map[string]bool{n.prefix: true}
	for _, a := range n.attrs {
		if a.prefix != "" && a.prefix != "xml" {
			used[a.prefix] = true
		}
	}
	for _, p := range inclusive {
		if p == "#default" {
			p = ""
		}
		if _, ok := n.lookup(p); ok {
			used[p] = true
		}
	}
	var prefixes []string
	now := rendered
	for p := range used {
		if p == "xml" {
			continue
		}
		uri, _ := n.lookup(p)
		if have, had := rendered[p]; had && have == uri || !had && p == "" && uri == "" {
			continue
		}
		if len(prefixes) == 0 {
			now = make(map[string]string, len(rendered)+2)
			for k, v := range rendered {
				now[k] = v
			}
		}
		now[p] = uri
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	name := n.local
	if n.prefix != "" {
		name = n.prefix + ":" + n.local
	}
	b.WriteString("<" + name)
	for _, p := range prefixes {
		if p == "" {
			b.WriteString(` xmlns="` + attrEscape.Replace(now[p]) + `"`)
		} else {
			b.WriteString(" xmlns:" + p + `="` + attrEscape.Replace(now[p]) + `"`)
		}
	}
	attrs := append([]xattr(nil), n.attrs...)
	sort.SliceStable(attrs, func(i, j int) bool {
		if attrs[i].ns != attrs[j].ns {
			return attrs[i].ns < attrs[j].ns
		}
		return attrs[i].local < attrs[j].local
	})
	for _, a := range attrs {
		an := a.local
		if a.prefix != "" {
			an = a.prefix + ":" + a.local
		}
		b.WriteString(" " + an + `="` + attrEscape.Replace(a.value) + `"`)
	}
	b.WriteString(">")
	for _, p := range n.parts {
		switch {
		case p.node == nil:
			b.WriteString(textEscape.Replace(p.text))
		case p.node != skip:
			p.node.write(b, now, skip, inclusive)
		}
	}
	b.WriteString("</" + name + ">")
}
