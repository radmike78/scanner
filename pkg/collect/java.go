package collect

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
)

// Java applications are shipped as archives inside archives: a Spring Boot
// "fat jar" or a war is one file with every library it uses packed inside,
// and those libraries are where the vulnerabilities are. Log4Shell was in a
// file called log4j-core-2.14.1.jar inside somebody else's application.
//
// So an archive is opened, and so are the archives inside it. Each library
// says who it is in META-INF/maven/GROUP/ARTIFACT/pom.properties when it was
// built with Maven. Libraries built another way (Spring, Tomcat, Hibernate
// and Kotlin among them) carry no coordinates, and are recognised by name
// from a short list. An archive that cannot be identified is reported as a
// gap, never passed over in silence.
//
// Archives are untrusted input. Every read is bounded: the size of one
// archive, how much is expanded from inside it, how deep nesting goes and
// how many entries are looked at.

const (
	// maxJarBytes is the largest archive read from a layer.
	maxJarBytes = 256 << 20
	// maxJarExpand is how much is read, in total, from inside one archive
	// and everything nested in it.
	maxJarExpand = 512 << 20
	// maxNestedJar is the largest archive opened from inside another.
	maxNestedJar = 96 << 20
	maxJarDepth  = 4
	// maxJarEntries bounds the entries looked at across one archive and
	// everything nested in it.
	maxJarEntries = 400000
)

// javaArchive reports whether a path is a Java archive worth opening.
func javaArchive(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".jar", ".war", ".ear", ".hpi", ".jpi":
		return true
	}
	return false
}

// jarFound is what one archive in a layer turned out to hold.
type jarFound struct {
	Pkgs []asset.Package `json:"p,omitempty"`
	// Unknown are library archives that could not be identified.
	Unknown []string `json:"u,omitempty"`
	// Problem says why an archive was not, or not fully, read.
	Problem string `json:"e,omitempty"`
}

// encode is what the walk keeps for an archive: not its bytes, which can be
// hundreds of megabytes, but what was found in them.
func (j jarFound) encode() []byte {
	raw, err := json.Marshal(j)
	if err != nil {
		return []byte(`{"e":"what it holds could not be recorded"}`)
	}
	return raw
}

type jarScan struct {
	out     jarFound
	budget  int64
	entries int
	seen    map[string]bool
}

// readJar inventories one archive and everything nested in it.
func readJar(data []byte, at string) jarFound {
	s := &jarScan{budget: maxJarExpand, seen: map[string]bool{}}
	s.scan(data, at, 0)
	return s.out
}

func (s *jarScan) add(group, artifact, version, at string) {
	group, artifact, version = strings.TrimSpace(group), strings.TrimSpace(artifact), strings.TrimSpace(version)
	if !coordRE.MatchString(group) || !coordRE.MatchString(artifact) || !javaVersionRE.MatchString(version) {
		return
	}
	name := group + ":" + artifact
	id := "java:" + name + ":" + version
	if s.seen[id+"@"+at] {
		return
	}
	s.seen[id+"@"+at] = true
	s.out.Pkgs = append(s.out.Pkgs, asset.Package{
		ID: id, Name: name, Version: version, Type: "java", Origin: asset.OriginImage,
		PURL: "pkg:maven/" + group + "/" + artifact + "@" + version, Locations: []string{at},
	})
}

var (
	coordRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}$`)
	javaVersionRE = regexp.MustCompile(`^[0-9][A-Za-z0-9_.+-]{0,99}$`)
	// fileVersionRE splits "spring-core-5.3.20" into a name and a version.
	fileVersionRE = regexp.MustCompile(`^(.+?)-(\d+(?:\.\d+)*(?:[.-][A-Za-z0-9]+)*)$`)
)

func (s *jarScan) read(f *zip.File, limit int64) ([]byte, bool) {
	// The size an entry declares is compared as the unsigned number it is:
	// one large enough to turn negative as a signed number must not pass.
	if f.UncompressedSize64 > math.MaxInt64 {
		return nil, false
	}
	if size := int64(f.UncompressedSize64); size > limit || size > s.budget {
		return nil, false
	}
	rc, err := f.Open()
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	// The declared size is not trusted: the read itself is capped.
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, false
	}
	s.budget -= int64(len(data))
	return data, true
}

func (s *jarScan) scan(data []byte, at string, depth int) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if depth == 0 {
			s.out.Problem = "it is not a readable archive"
		} else {
			s.out.Unknown = append(s.out.Unknown, at)
		}
		return
	}
	var (
		manifest map[string]string
		found    int
		nested   int
	)
	before := len(s.out.Pkgs)
	for _, f := range zr.File {
		s.entries++
		if s.entries > maxJarEntries {
			s.out.Problem = "it holds more entries than Krino will read"
			return
		}
		name := f.Name
		switch {
		case strings.HasPrefix(name, "META-INF/maven/") && strings.HasSuffix(name, "/pom.properties"):
			raw, ok := s.read(f, 64<<10)
			if !ok {
				continue
			}
			p := properties(raw)
			if strings.Contains(p["version"], "${") {
				continue
			}
			s.add(p["groupId"], p["artifactId"], p["version"], at)
			found++
		case name == "META-INF/MANIFEST.MF":
			if raw, ok := s.read(f, 1<<20); ok {
				manifest = manifestMain(raw)
			}
		case javaArchive(name) && !strings.HasSuffix(name, "/"):
			nested++
			inner := at + "!/" + name
			if depth+1 >= maxJarDepth {
				s.out.Unknown = append(s.out.Unknown, inner)
				continue
			}
			raw, ok := s.read(f, maxNestedJar)
			if !ok {
				s.out.Unknown = append(s.out.Unknown, inner)
				continue
			}
			s.scan(raw, inner, depth+1)
		}
	}
	if found > 0 || len(s.out.Pkgs) > before && nested == 0 {
		return
	}
	// No Maven coordinates inside. Try the file name and the manifest
	// against the libraries known to be built without them.
	base := strings.TrimSuffix(path.Base(at), path.Ext(at))
	artifact, version := base, ""
	if m := fileVersionRE.FindStringSubmatch(base); m != nil {
		artifact, version = m[1], m[2]
	}
	if version == "" {
		for _, k := range []string{"Implementation-Version", "Bundle-Version", "Specification-Version"} {
			if v := manifest[k]; javaVersionRE.MatchString(v) {
				version = v
				break
			}
		}
	}
	if group, art, ok := knownJavaGroup(artifact, version, manifest); ok && version != "" {
		s.add(group, art, version, at)
		return
	}
	// An application's own archive, the one that only wraps libraries, is
	// not a library and is not expected to be identified. A file that is
	// named like a library, or sits among libraries, is.
	libraryLike := fileVersionRE.MatchString(base) || depth > 0
	if libraryLike && nested == 0 && !jdkOwn(at) {
		s.out.Unknown = append(s.out.Unknown, at)
	}
}

// jdkOwn reports files that are part of a Java runtime itself.
func jdkOwn(at string) bool {
	top := at
	if i := strings.Index(top, "!/"); i >= 0 {
		top = top[:i]
	}
	if strings.Contains(top, "/jre/lib/") || strings.Contains(top, "/jvm/") || strings.Contains(top, "/openjdk/lib/") || strings.Contains(top, "/jdk/lib/") {
		return true
	}
	switch path.Base(top) {
	case "rt.jar", "jce.jar", "jsse.jar", "charsets.jar", "resources.jar", "tools.jar", "dt.jar", "jconsole.jar", "jfr.jar", "management-agent.jar", "jrt-fs.jar":
		return true
	}
	return false
}

// properties reads a Java properties file's simple key=value lines.
func properties(raw []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// manifestMain reads the main section of a jar manifest. A long value is
// continued on following lines that start with a space.
func manifestMain(raw []byte) map[string]string {
	out := map[string]string{}
	last := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if line == "" {
			break // the main section ends at the first blank line
		}
		if line[0] == ' ' && last != "" {
			out[last] += line[1:]
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			last = strings.TrimSpace(k)
			out[last] = strings.TrimSpace(v)
		}
	}
	return out
}

// springFramework are the modules of Spring Framework itself. Other
// "spring-" libraries belong to other projects with their own group.
var springFramework = map[string]bool{
	"spring-aop": true, "spring-aspects": true, "spring-beans": true, "spring-context": true, "spring-context-indexer": true,
	"spring-context-support": true, "spring-core": true, "spring-expression": true, "spring-instrument": true, "spring-jcl": true,
	"spring-jdbc": true, "spring-jms": true, "spring-messaging": true, "spring-orm": true, "spring-oxm": true, "spring-r2dbc": true,
	"spring-test": true, "spring-tx": true, "spring-web": true, "spring-webflux": true, "spring-webmvc": true, "spring-websocket": true,
}

// tomcatJars are the files of a Tomcat installation, which carry a version
// in their manifest and nothing in their name.
var tomcatJars = map[string]string{
	"catalina": "tomcat-catalina", "catalina-ant": "tomcat-catalina-ant", "catalina-ha": "tomcat-catalina-ha", "catalina-tribes": "tomcat-tribes",
	"catalina-storeconfig": "tomcat-storeconfig", "jasper": "tomcat-jasper", "jasper-el": "tomcat-jasper-el", "tomcat-coyote": "tomcat-coyote",
	"tomcat-util": "tomcat-util", "tomcat-util-scan": "tomcat-util-scan", "tomcat-api": "tomcat-api", "tomcat-jni": "tomcat-jni",
	"tomcat-dbcp": "tomcat-dbcp", "tomcat-jdbc": "tomcat-jdbc", "tomcat-websocket": "tomcat-websocket", "bootstrap": "tomcat-bootstrap", "tomcat-juli": "tomcat-juli",
}

// knownJavaGroup names the group of a library that is built without Maven
// coordinates inside it. Only libraries whose group is certain from their
// name are listed: a guess here would attach the wrong advisories.
func knownJavaGroup(artifact, version string, manifest map[string]string) (group, art string, ok bool) {
	major := 0
	if i := strings.IndexAny(version, ".-"); i > 0 {
		major, _ = strconv.Atoi(version[:i])
	} else {
		major, _ = strconv.Atoi(version)
	}
	title := manifest["Implementation-Title"]
	switch {
	case title == "Apache Tomcat" && tomcatJars[artifact] != "":
		return "org.apache.tomcat", tomcatJars[artifact], true
	case strings.HasPrefix(artifact, "tomcat-embed-"):
		return "org.apache.tomcat.embed", artifact, true
	case strings.HasPrefix(artifact, "spring-boot"):
		return "org.springframework.boot", artifact, true
	case strings.HasPrefix(artifact, "spring-security-"):
		return "org.springframework.security", artifact, true
	case strings.HasPrefix(artifact, "spring-data-"):
		return "org.springframework.data", artifact, true
	case strings.HasPrefix(artifact, "spring-cloud-"):
		return "org.springframework.cloud", artifact, true
	case springFramework[artifact]:
		return "org.springframework", artifact, true
	case artifact == "hibernate-core" || artifact == "hibernate-envers" || artifact == "hibernate-spatial":
		if major >= 6 {
			return "org.hibernate.orm", artifact, true
		}
		return "org.hibernate", artifact, true
	case strings.HasPrefix(artifact, "kotlin-stdlib") || artifact == "kotlin-reflect":
		return "org.jetbrains.kotlin", artifact, true
	case artifact == "groovy" || artifact == "groovy-all" || strings.HasPrefix(artifact, "groovy-"):
		if major >= 4 {
			return "org.apache.groovy", artifact, true
		}
		return "org.codehaus.groovy", artifact, true
	case strings.HasPrefix(artifact, "micrometer-"):
		return "io.micrometer", artifact, true
	case artifact == "reactor-core":
		return "io.projectreactor", artifact, true
	case strings.HasPrefix(artifact, "reactor-netty"):
		return "io.projectreactor.netty", artifact, true
	case artifact == "kafka-clients" || artifact == "kafka-streams" || strings.HasPrefix(artifact, "kafka_2."):
		return "org.apache.kafka", artifact, true
	case strings.HasPrefix(artifact, "lucene-"):
		return "org.apache.lucene", artifact, true
	case artifact == "elasticsearch":
		return "org.elasticsearch", artifact, true
	case len(artifact) > 3 && artifact[:2] == "bc" && strings.Contains(artifact, "-jdk"):
		// Bouncy Castle: bcprov-jdk18on, bcpkix-jdk15on and the rest.
		return "org.bouncycastle", artifact, true
	case artifact == "ant" || artifact == "ant-launcher":
		return "org.apache.ant", artifact, true
	case artifact == "asm" || strings.HasPrefix(artifact, "asm-"):
		return "org.ow2.asm", artifact, true
	case artifact == "caffeine":
		return "com.github.ben-manes.caffeine", artifact, true
	case artifact == "guice":
		return "com.google.inject", artifact, true
	case artifact == "jna" || artifact == "jna-platform":
		return "net.java.dev.jna", artifact, true
	case artifact == "tink":
		return "com.google.crypto.tink", artifact, true
	case artifact == "jbcrypt":
		return "org.mindrot", artifact, true
	case artifact == "dom4j":
		if major >= 2 {
			return "org.dom4j", artifact, true
		}
		return "dom4j", artifact, true
	}
	return "", "", false
}

// javaInventory turns what the walk found in Java archives into packages
// and gaps. owners says which files an operating system package installed:
// those are the vendor's to report on, not unknowns.
func javaInventory(a *asset.Asset, files map[string][]byte, owners map[string]string) {
	var paths []string
	for p := range files {
		if javaArchive(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	at := map[string]int{}
	var unknown, problems []string
	for _, p := range paths {
		var j jarFound
		if err := json.Unmarshal(files[p], &j); err != nil {
			j = jarFound{Problem: "what it holds could not be read back"}
		}
		for _, pkg := range j.Pkgs {
			if i, ok := at[pkg.ID]; ok {
				// The same library in several archives is one package in
				// several places. A few places are enough to find it.
				if len(a.Packages[i].Locations) < 5 {
					a.Packages[i].Locations = append(a.Packages[i].Locations, pkg.Locations...)
				}
				continue
			}
			at[pkg.ID] = len(a.Packages)
			a.Packages = append(a.Packages, pkg)
		}
		if owners[p] == "" {
			unknown = append(unknown, j.Unknown...)
		}
		if j.Problem != "" {
			problems = append(problems, p+" ("+j.Problem+")")
		}
	}
	if len(problems) > 0 {
		a.Partial = true
		a.Gaps = append(a.Gaps, fmt.Sprintf("%d Java archive(s) could not be read, so the libraries inside were not checked: %s", len(problems), sample(problems, 5)))
	}
	if len(unknown) > 0 {
		a.Partial = true
		short := make([]string, len(unknown))
		for i, u := range unknown {
			short[i] = path.Base(u)
		}
		sort.Strings(short)
		a.Gaps = append(a.Gaps, fmt.Sprintf("%d Java archive(s) carry no Maven coordinates and are not libraries Krino recognises by name, so they were not checked for vulnerabilities: %s", len(unknown), sample(short, 30)))
	}
}

func sample(in []string, n int) string {
	if len(in) <= n {
		return strings.Join(in, ", ")
	}
	return strings.Join(in[:n], ", ") + fmt.Sprintf(" and %d more", len(in)-n)
}
