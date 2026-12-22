package access

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// SAML statements are signed XML. This file reads XML into a small tree.
// Krino reads a provider's answer with it twice: once as it arrives, to
// refuse what does not belong in one, and once more after the signature
// has been checked, to read the name, groups and conditions from the
// signed part and nothing else. Checking the signature itself is not done
// here; see saml.go.
//
// It is deliberately narrow. A document type, an entity of the document's
// own, or a processing instruction is refused outright: none belongs in a
// SAML message, and each has been used to make two readers see two
// different documents.

const (
	xmlDepth = 64
	xmlNodes = 20000
	xmlNS    = "http://www.w3.org/XML/1998/namespace"
)

var errXML = errors.New("it is not well-formed XML of the kind SAML uses")

type xattr struct {
	prefix, local, ns, value string
}

// xpart is a piece of an element's content: text, or a child element.
type xpart struct {
	text string
	node *xnode
}

type xnode struct {
	prefix, local, ns string
	attrs             []xattr
	// decls are the namespaces declared on this element, by prefix.
	decls  map[string]string
	parent *xnode
	parts  []xpart
}

// lookup finds the namespace a prefix stands for at this element.
func (n *xnode) lookup(prefix string) (string, bool) {
	if prefix == "xml" {
		return xmlNS, true
	}
	for at := n; at != nil; at = at.parent {
		if uri, ok := at.decls[prefix]; ok {
			return uri, uri != "" || prefix == ""
		}
	}
	return "", false
}

func parseXML(data []byte) (*xnode, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n\ufeff"), []byte("<")) {
		return nil, errXML
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	d.Entity = nil
	// Only UTF-8 is read. A document that claims another encoding is refused.
	d.CharsetReader = func(string, io.Reader) (io.Reader, error) { return nil, errXML }
	var root, at *xnode
	depth, count := 0, 0
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errXML
		}
		switch t := tok.(type) {
		case xml.ProcInst:
			if t.Target != "xml" || root != nil {
				return nil, errXML
			}
		case xml.Directive:
			return nil, errXML // a document type, where entities are defined
		case xml.Comment:
		case xml.CharData:
			if at == nil {
				if len(bytes.TrimSpace(t)) != 0 {
					return nil, errXML
				}
				continue
			}
			at.parts = append(at.parts, xpart{text: string(t)})
		case xml.StartElement:
			if root != nil && at == nil {
				return nil, errXML // a second document after the first
			}
			if depth, count = depth+1, count+1; depth > xmlDepth || count > xmlNodes {
				return nil, errXML
			}
			n := &xnode{prefix: t.Name.Space, local: t.Name.Local, parent: at, decls: map[string]string{}}
			seen := map[string]bool{}
			for _, a := range t.Attr {
				switch {
				case a.Name.Space == "" && a.Name.Local == "xmlns":
					n.decls[""] = a.Value
				case a.Name.Space == "xmlns":
					if a.Value == "" || a.Name.Local == "xmlns" || a.Name.Local == "xml" && a.Value != xmlNS {
						return nil, errXML
					}
					n.decls[a.Name.Local] = a.Value
				default:
					n.attrs = append(n.attrs, xattr{prefix: a.Name.Space, local: a.Name.Local, value: a.Value})
				}
			}
			var ok bool
			if n.ns, ok = n.lookup(n.prefix); !ok && n.prefix != "" {
				return nil, errXML
			}
			for i := range n.attrs {
				a := &n.attrs[i]
				if a.prefix != "" {
					if a.ns, ok = n.lookup(a.prefix); !ok {
						return nil, errXML
					}
				}
				// The same attribute twice, however it is spelled.
				if key := a.ns + "\x00" + a.local; seen[key] {
					return nil, errXML
				} else {
					seen[key] = true
				}
			}
			if at == nil {
				root = n
			} else {
				at.parts = append(at.parts, xpart{node: n})
			}
			at = n
		case xml.EndElement:
			if at == nil || at.prefix != t.Name.Space || at.local != t.Name.Local {
				return nil, errXML
			}
			at, depth = at.parent, depth-1
		}
	}
	if root == nil || at != nil {
		return nil, errXML
	}
	return root, nil
}

// is reports whether the element has this namespace and name.
func (n *xnode) is(ns, local string) bool { return n != nil && n.ns == ns && n.local == local }

// all returns the child elements with a namespace and name.
func (n *xnode) all(ns, local string) []*xnode {
	var out []*xnode
	for _, p := range n.parts {
		if p.node.is(ns, local) {
			out = append(out, p.node)
		}
	}
	return out
}

// one returns the child element with a namespace and name when there is
// exactly one. Where a document may hold one of something, two is refused:
// two readers could each pick a different one.
func (n *xnode) one(ns, local string) *xnode {
	if all := n.all(ns, local); len(all) == 1 {
		return all[0]
	}
	return nil
}

// attr returns an attribute that has no prefix.
func (n *xnode) attr(local string) string {
	for _, a := range n.attrs {
		if a.prefix == "" && a.local == local {
			return a.value
		}
	}
	return ""
}

// text returns the element's own text, with any child elements' text.
func (n *xnode) text() string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	for _, p := range n.parts {
		if p.node != nil {
			b.WriteString(p.node.text())
		} else {
			b.WriteString(p.text)
		}
	}
	return strings.TrimSpace(b.String())
}

// walk visits the element and everything in it.
func (n *xnode) walk(visit func(*xnode)) {
	visit(n)
	for _, p := range n.parts {
		if p.node != nil {
			p.node.walk(visit)
		}
	}
}
