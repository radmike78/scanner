package plan

import (
	"bytes"
	"encoding/xml"
	"io"
	"path"
	"strings"
)

// Parse a closed subset. Element offsets come from the decoder rather than
// substring search, so comments or another equal version cannot redirect edits.
type pomElement struct {
	name, value string
	offset      int
	children    map[string][]*pomElement
}

func (e *pomElement) child(name string) *pomElement {
	if e == nil || len(e.children[name]) == 0 {
		return nil
	}
	return e.children[name][0]
}

func (e *pomElement) text(name string) string {
	if item := e.child(name); item != nil {
		return item.value
	}
	return ""
}

var pomChildren = map[string]string{
	"":                     "project",
	"project":              "modelVersion name description groupId artifactId version packaging parent modules properties dependencies dependencyManagement",
	"parent":               "groupId artifactId version",
	"modules":              "module",
	"dependencyManagement": "dependencies",
	"dependencies":         "dependency",
	"dependency":           "groupId artifactId version type scope",
}

const (
	pomNamespace = "http://maven.apache.org/POM/4.0.0"
	xsiNamespace = "http://www.w3.org/2001/XMLSchema-instance"
)

// Recognize Maven's generated header as inert metadata. Never fetch a schema.
func mavenHeader(attrs []xml.Attr) bool {
	seen := map[xml.Name]bool{}
	for _, a := range attrs {
		if seen[a.Name] {
			return false
		}
		seen[a.Name] = true
		switch a.Name {
		case xml.Name{Local: "xmlns"}:
			if a.Value != pomNamespace {
				return false
			}
		case xml.Name{Space: "xmlns", Local: "xsi"}:
			if a.Value != xsiNamespace {
				return false
			}
		case xml.Name{Space: xsiNamespace, Local: "schemaLocation"}:
			fields := strings.Fields(a.Value)
			if len(fields) != 2 || fields[0] != pomNamespace || fields[1] != "https://maven.apache.org/xsd/maven-4.0.0.xsd" && fields[1] != "http://maven.apache.org/xsd/maven-4.0.0.xsd" {
				return false
			}
		default:
			return false
		}
	}
	return seen[xml.Name{Local: "xmlns"}]
}

func mavenCompilerProperty(key string) bool {
	switch key {
	case "java.version", "maven.compiler.source", "maven.compiler.target", "maven.compiler.release", "project.build.sourceEncoding", "project.reporting.outputEncoding":
		return true
	}
	return false
}

func parsePom(data []byte) *pomElement {
	d := xml.NewDecoder(bytes.NewReader(data))
	root := &pomElement{children: map[string][]*pomElement{}}
	stack := []*pomElement{root}
	count := 0
	space := ""
	for {
		top := stack[len(stack)-1]
		pos := int(d.InputOffset())
		token, err := d.Token()
		if err == io.EOF && top == root {
			return root.child("project")
		}
		if err != nil {
			return nil
		}
		switch tok := token.(type) {
		case xml.StartElement:
			count++
			name := tok.Name.Local
			if count > 4096 || len(stack) > 8 || len(name) > 96 {
				return nil
			}
			if top == root {
				if len(tok.Attr) != 0 {
					if !mavenHeader(tok.Attr) {
						return nil
					}
					space = pomNamespace
				}
			} else if len(tok.Attr) != 0 {
				return nil
			}
			if tok.Name.Space != space || top.value != "" {
				return nil
			}
			if top.name == "properties" {
				if _, reserved := pomChildren[name]; reserved || !projectName.MatchString(name) || !strings.HasSuffix(name, ".version") && !mavenCompilerProperty(name) {
					return nil
				}
			} else if !strings.Contains(" "+pomChildren[top.name]+" ", " "+name+" ") {
				return nil
			}
			if len(top.children[name]) != 0 && name != "dependency" && name != "module" {
				return nil
			}
			c := &pomElement{name: name, children: map[string][]*pomElement{}}
			top.children[name] = append(top.children[name], c)
			stack = append(stack, c)
		case xml.EndElement:
			if top == root || top.value == "" && len(top.children) == 0 {
				return nil
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			s := strings.TrimSpace(string(tok))
			if s == "" {
				continue
			}
			if _, container := pomChildren[top.name]; container || top.name == "properties" || top.value != "" || len(s) > 256 || !bytes.Equal(data[pos:d.InputOffset()], tok) {
				return nil
			}
			if (top.name == "name" || top.name == "description" || mavenCompilerProperty(top.name)) && strings.ContainsAny(s, "$@") {
				return nil
			}
			top.value, top.offset = s, pos+bytes.Index(tok, []byte(s))
		case xml.ProcInst:
			if pos != 0 || tok.Target != "xml" {
				return nil
			}
		case xml.Comment:
		default:
			return nil
		}
	}
}

func (e *pomElement) coordinate() string { return e.text("groupId") + ":" + e.text("artifactId") }
func (e *pomElement) gav() string        { return e.coordinate() + ":" + e.text("version") }

type projectPOM struct {
	*pomElement
	input    SourceInput
	parent   *projectPOM
	managed  map[string]string
	imported []*projectPOM
}

// Resolve only literal local management references. Never extrapolate a
// version from a remote parent, ambiguous property, profile or foreign BOM.
func (p *javaProject) maven() error {
	projects := map[string]*projectPOM{}
	for _, src := range p.Inputs {
		if path.Base(src.Name) != "pom.xml" {
			return errJavaSource
		}
		doc := parsePom(p.data[src.Name])
		if doc == nil || doc.text("modelVersion") != "" && doc.text("modelVersion") != "4.0.0" {
			return errJavaSource
		}
		switch doc.text("packaging") {
		case "", "jar", "pom":
		default:
			return errJavaSource
		}
		projects[src.Name] = &projectPOM{pomElement: doc, input: src, managed: map[string]string{}}
	}
	root := projects["pom.xml"]
	if root == nil || root.child("parent") != nil {
		return errJavaSource
	}
	modules := map[string]bool{"pom.xml": true}
	if m := root.child("modules"); m != nil {
		if root.text("packaging") != "pom" {
			return errJavaSource
		}
		for _, item := range m.children["module"] {
			id := item.value + "/pom.xml"
			if !projectName.MatchString(item.value) || projects[id] == nil || modules[id] {
				return errJavaSource
			}
			modules[id] = true
		}
	}
	if len(projects) != len(modules) {
		return errJavaSource
	}
	local := map[string]*projectPOM{}
	for _, source := range p.Inputs {
		doc := projects[source.Name]
		if doc != root && doc.child("modules") != nil {
			return errJavaSource
		}
		g, v := doc.text("groupId"), doc.text("version")
		if par := doc.child("parent"); par != nil {
			if par.gav() != root.gav() || !javaCoordinate(par.coordinate()) || !projectName.MatchString(par.text("version")) {
				return errJavaSource
			}
			doc.parent = root
			if g == "" {
				g = par.text("groupId")
			}
			if v == "" {
				v = par.text("version")
			}
			// A property inherited from the root must not have module overrides.
			if a, b := doc.child("properties"), root.child("properties"); a != nil && b != nil {
				for key := range a.children {
					if b.child(key) != nil {
						return errJavaConflict
					}
				}
			}
		}
		if g != "" || v != "" || doc.text("artifactId") != "" || len(projects) > 1 {
			ga := g + ":" + doc.text("artifactId")
			if !javaCoordinate(ga) || !projectName.MatchString(v) || local[ga] != nil {
				return errJavaSource
			}
			local[ga] = doc
		}
	}
	for _, source := range p.Inputs {
		doc := projects[source.Name]
		if err := p.mavenDependencies(doc, local, true); err != nil {
			return err
		}
	}
	for _, source := range p.Inputs {
		doc := projects[source.Name]
		if err := p.mavenDependencies(doc, local, false); err != nil {
			return err
		}
	}
	if len(projects) > 1 && root.child("dependencies") == nil {
		p.MavenModules = p.moduleRequests(projects, local)
	}
	return nil
}

func (d *projectPOM) managedVersion(name string) string {
	for doc := d; doc != nil; doc = doc.parent {
		if s := doc.managed[name]; s != "" {
			return s
		}
		for _, bom := range doc.imported {
			if s := bom.managed[name]; s != "" {
				return s
			}
		}
	}
	return ""
}

func (p *javaProject) mavenDependencies(doc *projectPOM, local map[string]*projectPOM, management bool) error {
	parent := doc.pomElement
	role := p.Direct
	if management {
		parent = parent.child("dependencyManagement")
		role = p.Managed
	}
	deps := parent.child("dependencies")
	if deps == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, dep := range deps.children["dependency"] {
		name := dep.coordinate()
		if !javaCoordinate(name) || seen[name] {
			return errJavaConflict
		}
		seen[name] = true
		if dep.text("scope") == "import" {
			bom := local[name]
			if !management || dep.text("type") != "pom" || bom == nil || bom == doc || bom.text("packaging") != "pom" || bom.gav() != dep.gav() || bom.parent != nil {
				return errJavaSource
			}
			// Disallow chains and cycles of imports.
			if m := bom.child("dependencyManagement").child("dependencies"); m != nil {
				for _, entry := range m.children["dependency"] {
					if entry.text("scope") == "import" {
						return errJavaSource
					}
				}
			} else {
				return errJavaSource
			}
			doc.imported = append(doc.imported, bom)
			continue
		}
		if dep.text("type") != "" && dep.text("type") != "jar" {
			return errJavaSource
		}
		if dep.text("scope") != "" && dep.text("scope") != "compile" {
			p.ResolverReady = false
		}
		switch dep.text("scope") {
		case "", "compile", "runtime":
		default:
			return errJavaSource
		}
		if p.ResolverReady && !management {
			p.DeclarationOrder = append(p.DeclarationOrder, name)
		}
		src := doc.input
		version := dep.child("version")
		if version == nil {
			if management || doc.managedVersion(name) == "" {
				return errJavaConflict
			}
			if err := p.pin(src, name, doc.managedVersion(name), -1, role); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(version.value, "${") && strings.HasSuffix(version.value, "}") {
			key := version.value[2 : len(version.value)-1]
			version = doc.child("properties").child(key)
			if version == nil && doc.parent != nil {
				version = doc.parent.child("properties").child(key)
				src = doc.parent.input
			}
			// A property change must not silently move a second component.
			if version == nil || mavenCompilerProperty(key) || strings.HasPrefix(key, "project.") || strings.HasPrefix(key, "pom.") {
				return errJavaSource
			}
		}
		if local[name] != nil {
			if local[name] == doc || management || p.targets[name][0] != "" {
				return errJavaConflict
			}
		}
		if management {
			doc.managed[name] = version.value
		}
		if err := p.pin(src, name, version.value, version.offset, role); err != nil {
			return err
		}
	}
	return nil
}

// Keep every leaf's Maven ordering and inherited management independent.
// A reactor with inter-module builds, runtime scopes, or parent dependencies
// needs native reactor support and must never be collapsed to a flat request.
func (p *javaProject) moduleRequests(projects, local map[string]*projectPOM) map[string][2]string {
	requests := map[string][2]string{}
	for _, src := range p.Inputs {
		d := projects[src.Name]
		for _, dep := range d.child("dependencyManagement").child("dependencies").items("dependency") {
			scope := dep.text("scope")
			if scope != "" && scope != "compile" && scope != "import" {
				return nil
			}
			if scope != "import" && local[dep.coordinate()] != nil {
				return nil
			}
		}
		deps := d.child("dependencies")
		if deps == nil {
			continue
		}
		if d.text("packaging") == "pom" {
			return nil
		}
		leaf := JavaPlan{Tool: "Maven", Inputs: []SourceInput{src}, ResolverReady: true, Direct: map[string][2]string{}, Managed: map[string][2]string{}}
		for _, dep := range deps.children["dependency"] {
			name := dep.coordinate()
			if local[name] != nil || dep.text("scope") != "" && dep.text("scope") != "compile" {
				return nil
			}
			leaf.DeclarationOrder = append(leaf.DeclarationOrder, name)
			leaf.Direct[name] = p.Direct[name]
		}
		for name, pair := range p.Managed {
			if d.managedVersion(name) != "" {
				leaf.Managed[name] = pair
			}
		}
		before, e1 := leaf.MavenRequest(false)
		after, e2 := leaf.MavenRequest(true)
		if e1 != nil || e2 != nil {
			return nil
		}
		requests[src.Name] = [2]string{string(before), string(after)}
	}
	return requests
}

func (e *pomElement) items(name string) []*pomElement {
	if e == nil {
		return nil
	}
	return e.children[name]
}
