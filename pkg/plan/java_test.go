package plan

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"
)

func javaDep(name, version string) string {
	v := ""
	if version != "" {
		v = "<version>" + version + "</version>"
	}
	return "<dependency><groupId>lab</groupId><artifactId>" + name + "</artifactId>" + v + "</dependency>"
}
func javaManagement(deps string) string {
	return "<dependencyManagement><dependencies>" + deps + "</dependencies></dependencyManagement>"
}
func javaReactor(root, child string) map[string][]byte {
	parent := "<groupId>lab</groupId><artifactId>root</artifactId><version>1.0.0</version>"
	return map[string][]byte{
		"pom.xml":     []byte("<project>" + parent + "<packaging>pom</packaging><modules><module>app</module></modules>" + root + "</project>"),
		"app/pom.xml": []byte("<project><parent>" + parent + "</parent><artifactId>app</artifactId><dependencies>" + child + "</dependencies></project>"),
	}
}
func TestJavaReactor(t *testing.T) {
	const prop = "<properties><lib.version>1.1.0</lib.version></properties>"
	inputs := javaReactor(prop+javaManagement(javaDep("lib", "${lib.version}")), javaDep("lib", "")+javaDep("client", "1.0.0"))
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}, "lab:lib": {"1.1.0", "1.3.0"}}
	p, out, err := CoordinateJava(inputs, targets)
	if err != nil || len(p.Files) != 2 || p.ResolverReady || p.Direct["lab:lib"] != p.Managed["lab:lib"] {
		t.Fatal(p, err)
	}
	for _, file := range p.Files {
		if len(file.Edits) != 1 || !file.Matches(inputs[file.Name]) || file.Candidate != fingerprint(out[file.Name]) || file.Candidate == file.SHA256 {
			t.Fatal(file)
		}
	}
	if !bytes.Contains(out["pom.xml"], []byte("<lib.version>1.3.0")) || !bytes.Contains(out["app/pom.xml"], []byte(javaDep("client", "1.2.0"))) {
		t.Fatal("wrong edit")
	}
	if _, err := p.MavenRequest(true); err == nil {
		t.Fatal("flattened reactor")
	}
	// An inherited property cannot drive an unreviewed second update.
	shared := javaReactor(prop, javaDep("lib", "${lib.version}")+javaDep("other", "${lib.version}"))
	delete(targets, "lab:client")
	if _, _, err := CoordinateJava(shared, targets); err == nil {
		t.Fatal("indirectly changed unreviewed pin")
	}
	targets["lab:other"] = targets["lab:lib"]
	if p, _, err := CoordinateJava(shared, targets); err != nil || len(p.Files) != 1 || len(p.Files[0].Edits) != 1 {
		t.Fatal(p, err)
	}
}
func TestJavaLocalBOM(t *testing.T) {
	bom := "<groupId>lab</groupId><artifactId>pins</artifactId><version>1.0.0</version>"
	imported := "<dependency>" + bom + "<scope>import</scope><type>pom</type></dependency>"
	docs := javaReactor(javaManagement(imported), javaDep("lib", ""))
	docs["pom.xml"] = bytes.Replace(docs["pom.xml"], []byte("<modules>"), []byte("<modules><module>pins</module>"), 1)
	docs["pins/pom.xml"] = []byte("<project>" + bom + "<packaging>pom</packaging>" + javaManagement(javaDep("lib", "1.1.0")) + "</project>")
	targets := map[string][2]string{"lab:lib": {"1.1.0", "1.3.0"}}
	p, _, err := CoordinateJava(docs, targets)
	if err != nil || len(p.Files) != 1 || p.Files[0].Name != "pins/pom.xml" || p.Direct["lab:lib"] != targets["lab:lib"] {
		t.Fatal(p, err)
	}
	docs["pins/pom.xml"] = bytes.Replace(docs["pins/pom.xml"], []byte("1.0.0"), []byte("2.0.0"), 1)
	if _, _, err := CoordinateJava(docs, targets); err == nil {
		t.Fatal("wrong BOM")
	}
}
func TestJavaMavenLocks(t *testing.T) {
	docs := map[string][]byte{"pom.xml": []byte("<project>" + javaManagement(javaDep("lib", "1.1.0")) + "<dependencies>" + javaDep("client", "1.0.0") + javaDep("auth", "1.0.1") + "</dependencies></project>")}
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}, "lab:lib": {"1.1.0", "1.3.0"}}
	p, _, err := CoordinateJava(docs, targets)
	if err != nil {
		t.Fatal(err)
	}
	req, err := p.MavenRequest(true)
	if err != nil || string(req) != "D lab:client:1.2.0\nD lab:auth:1.0.1\nM lab:lib:1.3.0\n" {
		t.Fatal(string(req), err)
	}
	approved := map[string][2]string{}
	row := func(key string) string {
		pair := [2]string{fingerprint([]byte(key + ".pom")), fingerprint([]byte(key + ".jar"))}
		approved[key] = pair
		return key + " " + pair[0] + " " + pair[1] + "\n"
	}
	old := []byte(row("lab:client:1.0.0") + row("lab:lib:1.1.0") + row("lab:auth:1.0.1") + row("lab:util:1.0.4"))
	next := row("lab:client:1.2.0") + row("lab:lib:1.3.0") + row("lab:auth:1.0.1") + row("lab:util:1.0.4")
	graph, err := p.CompareMavenLocks(old, []byte(next), approved)
	if err != nil || graph.Transitive["lab:lib"] != targets["lab:lib"] {
		t.Fatal(err)
	}
	for _, bad := range []string{next + row("lab:extra:1.0.0"), strings.Replace(next, row("lab:util:1.0.4"), row("lab:util:2.0.0"), 1), string(old), strings.Replace(next, row("lab:lib:1.3.0"), "", 1), next + next} {
		if _, err := p.CompareMavenLocks(old, []byte(bad), approved); err == nil {
			t.Fatal("unexpected lock accepted")
		}
	}
	delete(approved, "lab:lib:1.3.0")
	if _, err := p.CompareMavenLocks(old, []byte(next), approved); err == nil {
		t.Fatal("unapproved jar")
	}
}
func TestJavaGradleLocks(t *testing.T) {
	const key = "app/gradle.lockfile"
	old := "# generated\nlab:client:1.0.0=compileClasspath,runtimeClasspath\nlab:lib:1.1.0=runtimeClasspath\nempty=testCompileOnly\n"
	inputs := map[string][]byte{"app/build.gradle.kts": []byte("dependencies {\n implementation(\"lab:client:1.0.0\")\n}"), key: []byte(old)}
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}}
	p, out, err := CoordinateJava(inputs, targets)
	if err != nil || len(p.Files) != 1 || p.Locked["lab:lib"][0] != "1.1.0" || string(out[key]) != old {
		t.Fatal(p, err)
	}
	lock := map[string][]byte{key: []byte(old)}
	next := strings.Replace(old, "1.0.0", "1.2.0", 1)
	if err := p.CompareGradleLocks(lock, map[string][]byte{key: []byte(next)}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{old, strings.Replace(next, "1.1.0", "1.1.1", 1), strings.Replace(next, "compileClasspath,", "", 1), strings.Replace(next, "testCompileOnly", "", 1), next + next} {
		if p.CompareGradleLocks(lock, map[string][]byte{key: []byte(bad)}) == nil {
			t.Fatal("unexpected configuration")
		}
	}
}
func TestJavaReject(t *testing.T) {
	valid := "<project><dependencies>" + javaDep("client", "1.0.0") + "</dependencies></project>"
	gradle := "dependencies { implementation 'lab:client:1.0.0' }"
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}}
	for _, docs := range []map[string][]byte{
		{"../pom.xml": []byte(valid)},
		{"pom.xml": []byte(valid + valid)},
		{"pom.xml": []byte(strings.Replace(valid, "<dependencies>", "<dependencies>"+javaDep("client", "1.0.0"), 1))},
		{"pom.xml": []byte(strings.Replace(valid, "1.0.0", "[1,2)", 1))},
		{"pom.xml": []byte("<!DOCTYPE test>" + valid)},
		{"pom.xml": []byte("<project><!--" + valid + "--></project>")},
		{"pom.xml": []byte(strings.Replace(valid, "1.0.0", "${missing.version}", 1))},
		{"pom.xml": []byte(strings.Replace(valid, "<project>", "<project><profiles/>", 1))},
		{"pom.xml": []byte(valid), "build.gradle": []byte(gradle)},
		{"build.gradle": []byte("apply plugin: 'java'\n" + gradle)},
		{"build.gradle": []byte(gradle), "app/build.gradle": []byte(strings.Replace(gradle, "1.0.0", "1.0.9", 1))},
		{"build.gradle": []byte(gradle), "gradle.lockfile": []byte("lab:client:1.0.1=test\n")},
		javaReactor(javaManagement(javaDep("client", "1.1.0")), javaDep("client", "1.0.0")),
	} {
		if p, files, err := CoordinateJava(docs, targets); err == nil || p != nil || files != nil {
			t.Fatal("unsafe source accepted", p)
		}
	}
}

// TestJavaNativeTrial cross-checks the real Maven Resolver requests and
// outputs from scripts/java_trial.py. No dependency code is executed here.
func TestJavaNativeTrial(t *testing.T) {
	raw := os.Getenv("KRINO_MAVEN_TRIAL")
	if raw == "" {
		t.Skip("run the offline Java trial to supply Maven resolution evidence")
	}
	var records struct {
		Source    string               `json:"original_pom"`
		Updated   string               `json:"candidate_pom"`
		Original  string               `json:"original"`
		Candidate string               `json:"candidate"`
		Recovery  string               `json:"recovery"`
		Base      string               `json:"original_request"`
		Next      string               `json:"candidate_request"`
		Reset     string               `json:"recovery_request"`
		Approved  map[string][2]string `json:"approved"`
	}
	if json.Unmarshal([]byte(raw), &records, json.RejectUnknownMembers(true)) != nil || records.Original != records.Recovery || records.Base != records.Reset {
		t.Fatal("unexpected baseline")
	}
	doc := "<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId><artifactId>ledger</artifactId><version>1.0.0</version>" + javaManagement(javaDep("lib", "1.1.0")) + "<dependencies>" + javaDep("client", "1.0.0") + "</dependencies></project>"
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}, "lab:lib": {"1.1.0", "1.3.0"}}
	p, files, err := CoordinateJava(map[string][]byte{"pom.xml": []byte(doc)}, targets)
	if err != nil || doc != records.Source || string(files["pom.xml"]) != records.Updated {
		t.Fatal("native trial source does not match planned edits")
	}
	for candidate, want := range map[bool]string{false: records.Base, true: records.Next} {
		req, err := p.MavenRequest(candidate)
		if err != nil || string(req) != want {
			t.Fatal("native request does not match plan")
		}
	}
	graph, err := p.CompareMavenLocks([]byte(records.Original), []byte(records.Candidate), records.Approved)
	if err != nil || graph.Transitive["lab:lib"] != targets["lab:lib"] || len(graph.Transitive) != 1 {
		t.Fatal("native output does not match plan")
	}
}

func TestJavaModuleResolution(t *testing.T) {
	docs := javaReactor(javaManagement(javaDep("lib", "1.1.0")), javaDep("lib", "")+javaDep("client", "1.0.0"))
	docs["pom.xml"] = bytes.Replace(docs["pom.xml"], []byte("<modules>"), []byte("<modules><module>auth</module>"), 1)
	docs["auth/pom.xml"] = javaReactor("", javaDep("client", "1.0.0"))["app/pom.xml"]
	docs["auth/pom.xml"] = bytes.Replace(docs["auth/pom.xml"], []byte(">app<"), []byte(">auth<"), 1)
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}, "lab:lib": {"1.1.0", "1.3.0"}}
	p, _, err := CoordinateJava(docs, targets)
	if err != nil || len(p.MavenModules) != 2 || p.MavenModules["auth/pom.xml"][1] != "D lab:client:1.2.0\nM lab:lib:1.3.0\n" || p.MavenModules["app/pom.xml"][0] != "D lab:lib:1.1.0\nD lab:client:1.0.0\nM lab:lib:1.1.0\n" {
		t.Fatal(err, p)
	}
	docs["auth/pom.xml"] = bytes.Replace(docs["auth/pom.xml"], []byte("<dependencies>"), []byte("<dependencies>"+javaDep("app", "1.0.0")), 1)
	p, _, err = CoordinateJava(docs, targets)
	if err != nil || p.MavenModules != nil {
		t.Fatal("unexpected reactor projection", err, p)
	}
}

func TestJavaMavenMetadata(t *testing.T) {
	doc := `<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <name>Ledger client</name><description>Local demonstration</description>
  <properties><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding><maven.compiler.release>21</maven.compiler.release></properties>
  <dependencies><dependency><groupId>lab</groupId><artifactId>client</artifactId><version>1.0.0</version><type>jar</type><scope>compile</scope></dependency></dependencies>
 </project>`
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}}
	p, _, err := CoordinateJava(map[string][]byte{"pom.xml": []byte(doc)}, targets)
	if err != nil || !p.ResolverReady {
		t.Fatal(err, p)
	}
	for _, bad := range []string{strings.Replace(doc, "https://maven.apache.org", "https://example.invalid", 1), strings.Replace(doc, "Local", "$"+"{client.version}", 1), strings.Replace(doc, "compile</scope>", "system</scope>", 1)} {
		if _, _, err := CoordinateJava(map[string][]byte{"pom.xml": []byte(bad)}, targets); err == nil {
			t.Fatal("unsupported metadata")
		}
	}
}

func TestJavaGradleCatalog(t *testing.T) {
	catalog := `[versions]
suite = "1.0.0"
[libraries]
ledger-client = { module = "lab:client", version.ref = "suite" }
ledger-lib = { module = "lab:lib", version.ref = "suite" }
`
	build := `plugins { java }
repositories { mavenCentral() }
dependencyLocking { lockAllConfigurations() }
dependencies {
  implementation(libs.ledger.client)
  implementation(libs.ledger.lib)
}
`
	key := "app/gradle.lockfile"
	lock := "lab:client:1.0.0=compileClasspath\nlab:lib:1.0.0=compileClasspath\n"
	data := map[string][]byte{gradleCatalogName: []byte(catalog), "app/build.gradle.kts": []byte(build), key: []byte(lock)}
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}}
	if _, _, err := CoordinateJava(data, targets); err == nil {
		t.Fatal("shared pin changed behind review")
	}
	targets["lab:lib"] = targets["lab:client"]
	p, out, err := CoordinateJava(data, targets)
	if err != nil || len(p.Files) != 1 || len(p.Files[0].Edits) != 1 || string(out[gradleCatalogName]) != strings.Replace(catalog, "1.0.0", "1.2.0", 1) {
		t.Fatal(err, p)
	}
	if err := p.CompareGradleLocks(map[string][]byte{key: []byte(lock)}, map[string][]byte{key: []byte(strings.ReplaceAll(lock, "1.0.0", "1.2.0"))}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{catalog + "[plugins]\n", strings.Replace(catalog, "ledger-client", "ledger-lib", 1), strings.Replace(catalog, "ledger-client", "unused", 1), strings.Replace(catalog, "suite =", "suite = \"1.0.0\"\nsuite =", 1)} {
		data[gradleCatalogName] = []byte(bad)
		if _, _, err := CoordinateJava(data, targets); err == nil {
			t.Fatal("unreviewed catalog accepted")
		}
	}
}

func TestGradleReviewedTransitive(t *testing.T) {
	const locks = "lab:client:1.0.0=compileClasspath,runtimeClasspath\nlab:lib:1.1.0=compileClasspath,runtimeClasspath\nempty=\n"
	files := map[string][]byte{
		"build.gradle.kts": []byte("dependencies { implementation(libs.lab.client) }"),
		gradleCatalogName:  []byte("[versions]\nservice = \"1.0.0\"\n[libraries]\nlab-client = { module = \"lab:client\", version.ref = \"service\" }\n"),
		"gradle.lockfile":  []byte(locks),
	}
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.0.2"}, "lab:lib": {"1.1.0", "1.1.1"}}
	p, _, err := CoordinateJava(files, targets)
	if err != nil || !p.GradleImportReady(files) || len(p.GradleTransitive()) != 1 || p.GradleTransitive()["lab:lib"] != targets["lab:lib"] {
		t.Fatal(p, err)
	}
	next := strings.NewReplacer("1.0.0", "1.0.2", "1.1.0", "1.1.1").Replace(locks)
	before := map[string][]byte{"gradle.lockfile": []byte(locks)}
	compare := func(after string) error {
		return p.CompareGradleLocks(before, map[string][]byte{"gradle.lockfile": []byte(after)})
	}
	if compare(next) != nil || compare(strings.Replace(next, "1.1.1", "1.1.2", 1)) == nil {
		t.Fatal("changed transitive lock was not bound to the review")
	}
	if _, _, err := CoordinateJava(files, map[string][2]string{"lab:lib": targets["lab:lib"]}); err == nil {
		t.Fatal("lock-only change without source correction")
	}
	files["gradle.lockfile"] = []byte(strings.Replace(locks, "1.1.0=compileClasspath,", "1.1.0=", 1))
	if _, _, err := CoordinateJava(files, targets); err == nil {
		t.Fatal("unsupported transitive scope accepted")
	}
}
