package depfix

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/finding"
)

func found(typ, name, version, id, fixed string) finding.Finding {
	return finding.Finding{ID: id, RuleID: id, Category: finding.CategoryVulnerability, FixedVersion: fixed,
		Package: &finding.PackageRef{Name: name, Version: version, Type: typ}}
}

// The numbers for urllib3 are the ones a real scan gave.
func urllib3() []finding.Finding {
	var fs []finding.Finding
	for _, c := range [][2]string{{"CVE-2023-43804", "1.26.17"}, {"CVE-2023-45803", "1.26.18"}, {"CVE-2024-37891", "1.26.19"},
		{"CVE-2025-50181", "2.5.0"}, {"CVE-2026-21441", "2.6.3"}, {"CVE-2026-97687", "2.8.0"}} {
		fs = append(fs, found("python", "urllib3", "1.26.5", c[0], c[1]))
	}
	return fs
}

func TestNobodyIsMovedToANewMajorVersionByATool(t *testing.T) {
	fs := append(urllib3(),
		found("npm", "lodash", "4.17.15", "CVE-2020-8203", "4.17.19"), found("npm", "lodash", "4.17.15", "CVE-2021-23337", "4.17.21"),
		found("java", "org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2021-44228", "2.15.0"),
		found("python", "onlymajor", "1.0.0", "CVE-2026-1", "2.0.0"),
		found("rpm", "openssl-libs", "3.0.7-1.el9", "CVE-2026-2", "3.0.7-9.el9"),
		found("python", "nofix", "1.0.0", "CVE-2026-3", ""),
	)
	got := map[string]Want{}
	for _, w := range Choose(fs, false) {
		got[w.Name] = w
	}
	if len(got) != 4 {
		t.Fatalf("wants = %+v", got)
	}
	if w := got["urllib3"]; w.To != "1.26.19" || strings.Join(w.Closes, ",") != "CVE-2023-43804,CVE-2023-45803,CVE-2024-37891" || len(w.Remain) != 3 {
		t.Errorf("urllib3 = %+v", w)
	}
	if w := got["lodash"]; w.To != "4.17.21" || len(w.Closes) != 2 || len(w.Remain) != 0 {
		t.Errorf("lodash = %+v", w)
	}
	if w := got["org.apache.logging.log4j:log4j-core"]; w.To != "2.15.0" {
		t.Errorf("log4j = %+v", w)
	}
	// Fixed only in a new major version: reported, and not moved.
	if w := got["onlymajor"]; w.To != "" || len(w.Remain) != 1 {
		t.Errorf("onlymajor = %+v", w)
	}
	// Unless that is what was asked for.
	for _, w := range Choose(fs, true) {
		if w.Name == "urllib3" && (w.To != "2.8.0" || len(w.Closes) != 6 || len(w.Remain) != 0) {
			t.Errorf("urllib3, allowing a major version = %+v", w)
		}
	}
}

func wants() []Want {
	return []Want{
		{Type: "python", Name: "urllib3", From: "1.26.5", To: "1.26.19"}, {Type: "python", Name: "Typing_Extensions", From: "4.0.0", To: "4.0.1"},
		{Type: "python", Name: "hashed", From: "1.0", To: "1.1"}, {Type: "python", Name: "ranged", From: "1.0", To: "1.1"}, {Type: "python", Name: "loose", From: "1.0", To: "1.1"},
		{Type: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21"}, {Type: "npm", Name: "@scope/pkg", From: "1.0.0", To: "1.0.4"}, {Type: "npm", Name: "fromgit", From: "1.0.0", To: "1.0.1"},
		{Type: "java", Name: "org.apache.logging.log4j:log4j-core", From: "2.14.1", To: "2.15.0"}, {Type: "java", Name: "com.fasterxml.jackson.core:jackson-databind", From: "2.13.0", To: "2.13.4"},
		{Type: "java", Name: "org.example:shared", From: "1.0", To: "1.1"}, {Type: "java", Name: "org.example:managed", From: "1.0", To: "1.1"},
		{Type: "python", Name: "onlymajor", From: "1.0.0", To: ""},
	}
}

func TestARequirementsFileKeepsEverythingButTheVersion(t *testing.T) {
	before := "# Web\r\nflask==2.0.1\nurllib3==1.26.5  # pinned for the proxy fix\n" +
		"typing-extensions[extra] == 4.0.0 ; python_version < \"3.11\"\n" +
		"hashed==1.0 --hash=sha256:abc\nranged>=1.0,<2\nloose\n-r other.txt\nurllib3==1.26.20\nonlymajor==1.0.0\n"
	after, applied, notes := Apply("app/requirements.txt", before, wants())
	want := "# Web\r\nflask==2.0.1\nurllib3==1.26.19  # pinned for the proxy fix\n" +
		"typing-extensions[extra] == 4.0.1 ; python_version < \"3.11\"\n" +
		"hashed==1.0 --hash=sha256:abc\nranged>=1.0,<2\nloose\n-r other.txt\nurllib3==1.26.20\nonlymajor==1.0.0\n"
	if after != want {
		t.Errorf("\n got %q\nwant %q", after, want)
	}
	if len(applied) != 2 || applied[0].Line != 3 || applied[0].Was != "1.26.5" || applied[1].Name != "Typing_Extensions" {
		t.Errorf("applied = %+v", applied)
	}
	said := strings.Join(notes, " | ")
	for _, must := range []string{"line 5: hashed is not changed: it is pinned by hash", "line 6: ranged is not changed: the file gives a range", "line 7: loose is not changed: the file does not hold it to a version"} {
		if !strings.Contains(said, must) {
			t.Errorf("notes %q are missing %q", said, must)
		}
	}
	if len(notes) != 3 {
		t.Errorf("notes = %q", notes)
	}
}

func TestAPackageFileKeepsItsOperators(t *testing.T) {
	before := "{\n  \"name\": \"shop\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"lodash\": \"^4.17.15\",\n    \"@scope/pkg\": \"1.0.0\",\n    \"fromgit\": \"github:acme/fromgit#main\",\n    \"express\": \"~4.18.2\"\n  }\n}\n"
	after, applied, notes := Apply("web/package.json", before, wants())
	if !strings.Contains(after, `"lodash": "^4.17.21",`) || !strings.Contains(after, `"@scope/pkg": "1.0.4",`) || !strings.Contains(after, `"express": "~4.18.2"`) || !strings.Contains(after, `"version": "1.0.0"`) {
		t.Errorf("after = %s", after)
	}
	if len(applied) != 2 || len(notes) != 1 || !strings.Contains(notes[0], "fromgit is not changed") {
		t.Errorf("applied = %+v, notes = %q", applied, notes)
	}
	// Nothing else moved.
	if strings.Count(after, "\n") != strings.Count(before, "\n") || len(after) != len(before) {
		t.Errorf("the file changed by more than the versions: %d -> %d bytes", len(before), len(after))
	}
}

func TestAPomFileIsChangedWhereItStatesAVersion(t *testing.T) {
	before := `<project>
  <properties>
    <jackson.version>2.13.0</jackson.version>
    <shared.version>1.0</shared.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency><groupId>org.example</groupId><artifactId>shared</artifactId><version>${shared.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>other</artifactId><version>${shared.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>managed</artifactId></dependency>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-api</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
`
	after, applied, notes := Apply("pom.xml", before, wants())
	for _, must := range []string{"<artifactId>log4j-core</artifactId>\n      <version>2.15.0</version>", "<jackson.version>2.13.4</jackson.version>", "<shared.version>1.0</shared.version>",
		"<artifactId>log4j-api</artifactId>\n      <version>2.14.1</version>"} {
		if !strings.Contains(after, must) {
			t.Errorf("after is missing %q:\n%s", must, after)
		}
	}
	if len(applied) != 2 || applied[0].Line != 3 || applied[1].Line != 10 {
		t.Errorf("applied = %+v", applied)
	}
	said := strings.Join(notes, " | ")
	if len(notes) != 2 || !strings.Contains(said, "org.example:shared is not changed: its version is the property shared.version, which other dependencies use too") || !strings.Contains(said, "org.example:managed is not changed: this file does not give its version") {
		t.Errorf("notes = %q", notes)
	}
}

func TestOnlyFilesItKnowsAreTouched(t *testing.T) {
	for p, want := range map[string]bool{"requirements.txt": true, "app/requirements-dev.txt": true, "constraints.txt": true, "web/package.json": true, "svc/pom.xml": true,
		"pyproject.toml": true, "svc/build.gradle": true, "build.gradle.kts": true, "go.mod": true,
		"package-lock.json": false, "notes.txt": false, "Pipfile": false, "go.sum": false, "poetry.lock": false, "settings.gradle": false} {
		if Candidate(p) != want {
			t.Errorf("Candidate(%s) = %v", p, !want)
		}
	}
	if after, applied, notes := Apply("go.sum", "module x\n", wants()); after != "module x\n" || applied != nil || notes != nil {
		t.Error("a file it does not know was changed")
	}
}

func FuzzApply(f *testing.F) {
	f.Add("requirements.txt", "urllib3==1.26.5\n")
	f.Add("package.json", "{\"dependencies\":{\n\"lodash\": \"^4.17.15\"\n}}")
	f.Add("pyproject.toml", "[project]\ndependencies = [\"urllib3==1.26.5\", 'lodash']\n[tool.poetry.dependencies]\nurllib3 = \"^1.26.5\"\n")
	f.Add("build.gradle", "implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n")
	f.Add("go.mod", "require (\n\tgolang.org/x/net v0.17.0 // indirect\n)\n")
	f.Add("pom.xml", "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${a}</version></dependency><a>1</a>")
	f.Fuzz(func(t *testing.T, name, contents string) {
		after, applied, _ := Apply(name, contents, wants())
		if len(applied) == 0 && after != contents {
			t.Fatalf("changed with nothing applied")
		}
	})
}
