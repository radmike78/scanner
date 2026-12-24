package depfix

import (
	"strings"
	"testing"
)

func goWants() []Want {
	return append(wants(),
		Want{Type: "golang", Name: "golang.org/x/net", From: "0.17.0", To: "0.23.0"},
		Want{Type: "golang", Name: "github.com/example/replaced", From: "1.0.0", To: "1.0.1"},
		Want{Type: "golang", Name: "github.com/example/major", From: "1.4.0", To: "2.0.1"},
		Want{Type: "golang", Name: "github.com/example/done", From: "1.2.0", To: "1.2.3"})
}

// A pyproject.toml is changed only where it lists dependencies: the
// project's own lists, and the tables Poetry keeps.
func TestAPyprojectFileIsChangedOnlyWhereItListsDependencies(t *testing.T) {
	before := `[project]
name = "urllib3"            # the project's own name is not a dependency
version = "1.26.5"
requires-python = ">=3.9"
dependencies = [
    "flask==3.0.0",
    "urllib3==1.26.5",  # pinned for the proxy fix
    'typing_extensions[extra] == 4.0.0 ; python_version < "3.11"',
    "ranged>=1.0,<2",
    "loose",
]

[project.optional-dependencies]
dev = ["urllib3==1.26.5", "pytest==8.0.0"]

[project.urls]
urllib3 = "https://example.com/urllib3==1.26.5"

[tool.poetry.dependencies]
python = "^3.11"
urllib3 = "^1.26.5"
hashed = { version = "1.0", extras = ["x"] }
ranged = ">=1.0,<2"

[tool.poetry.group.dev.dependencies]
loose = "*"

[tool.other]
urllib3 = "1.26.5"
`
	after, applied, notes := Apply("pyproject.toml", before, wants())
	for _, must := range []string{
		`    "urllib3==1.26.19",  # pinned for the proxy fix`,
		`    'typing_extensions[extra] == 4.0.1 ; python_version < "3.11"',`,
		`dev = ["urllib3==1.26.19", "pytest==8.0.0"]`,
		`urllib3 = "^1.26.19"`,
		`hashed = { version = "1.1", extras = ["x"] }`,
		// Not dependencies, whatever they look like.
		`name = "urllib3"            # the project's own name is not a dependency`,
		`version = "1.26.5"`,
		`urllib3 = "https://example.com/urllib3==1.26.5"`,
		"[tool.other]\nurllib3 = \"1.26.5\"",
		`python = "^3.11"`,
	} {
		if !strings.Contains(after, must) {
			t.Errorf("the file does not have %q:\n%s", must, after)
		}
	}
	if len(applied) != 5 {
		t.Errorf("applied = %+v", applied)
	}
	said := strings.Join(notes, " | ")
	for _, must := range []string{"line 9: ranged is not changed: the file gives a range", "line 10: loose is not changed: the file does not hold it to a version",
		`line 23: ranged is not changed: its version is given as ">=1.0,<2"`, `line 26: loose is not changed: its version is given as "*"`} {
		if !strings.Contains(said, must) {
			t.Errorf("notes %q are missing %q", said, must)
		}
	}
	if strings.Count(after, "\n") != strings.Count(before, "\n") {
		t.Error("lines were added or removed")
	}
	// A second pass finds nothing left to do.
	if again, applied, _ := Apply("pyproject.toml", after, wants()); again != after || len(applied) != 0 {
		t.Errorf("a second pass changed %d more", len(applied))
	}
}

func TestAGradleFileIsChangedWhereItWritesTheVersionOut(t *testing.T) {
	before := `dependencies {
    implementation 'org.apache.logging.log4j:log4j-core:2.14.1'
    implementation("com.fasterxml.jackson.core:jackson-databind:2.13.0")
    runtimeOnly group: 'org.example', name: 'shared', version: '1.0'
    implementation "org.example:managed:${managedVersion}"
    testImplementation 'org.apache.logging.log4j:log4j-core:2.17.0'
    // implementation 'org.apache.logging.log4j:log4j-core:2.14.1'
    implementation 'org.other:untouched:1.0'
}
`
	for _, name := range []string{"build.gradle", "app/build.gradle.kts"} {
		after, applied, notes := Apply(name, before, wants())
		for _, must := range []string{
			`implementation 'org.apache.logging.log4j:log4j-core:2.15.0'`,
			`implementation("com.fasterxml.jackson.core:jackson-databind:2.13.4")`,
			`runtimeOnly group: 'org.example', name: 'shared', version: '1.1'`,
			`testImplementation 'org.apache.logging.log4j:log4j-core:2.17.0'`,
			`// implementation 'org.apache.logging.log4j:log4j-core:2.14.1'`,
			`implementation 'org.other:untouched:1.0'`,
			`"org.example:managed:${managedVersion}"`,
		} {
			if !strings.Contains(after, must) {
				t.Errorf("%s does not have %q:\n%s", name, must, after)
			}
		}
		if len(applied) != 3 || len(notes) != 1 || !strings.Contains(notes[0], "org.example:managed is not changed: its version is given as") {
			t.Errorf("%s: applied = %+v, notes = %q", name, applied, notes)
		}
	}
}

func TestAGoModFileIsChangedInItsRequirements(t *testing.T) {
	before := `module example.com/shop

go 1.22

require (
	golang.org/x/net v0.17.0 // indirect
	github.com/example/done v1.2.3
	github.com/example/major v1.4.0
	github.com/other/untouched v1.0.0
)

require github.com/example/replaced v1.0.0

replace github.com/example/replaced => ../replaced

exclude golang.org/x/net v0.17.0
`
	after, applied, notes := Apply("svc/go.mod", before, goWants())
	for _, must := range []string{
		"\tgolang.org/x/net v0.23.0 // indirect\n",
		"\tgithub.com/example/done v1.2.3\n",
		"\tgithub.com/example/major v1.4.0\n",
		"require github.com/example/replaced v1.0.1\n",
		"exclude golang.org/x/net v0.17.0\n",
		"go 1.22\n",
	} {
		if !strings.Contains(after, must) {
			t.Errorf("go.mod does not have %q:\n%s", must, after)
		}
	}
	if len(applied) != 2 || applied[0].Name != "golang.org/x/net" || applied[0].Was != "0.17.0" {
		t.Errorf("applied = %+v", applied)
	}
	said := strings.Join(notes, " | ")
	if !strings.Contains(said, "github.com/example/major is not changed: the fix is in v2") || !strings.Contains(said, "github.com/example/replaced is not changed: the file replaces it") {
		t.Errorf("notes = %q", notes)
	}
}

// The standard library is not something a go.mod names a version of.
func TestTheGoStandardLibraryIsNotALibraryToMove(t *testing.T) {
	got := Choose(append(urllib3(), found("golang", "stdlib", "1.22.1", "CVE-2026-1", "1.22.9"), found("golang", "golang.org/x/net", "0.17.0", "CVE-2026-2", "0.23.0")), false)
	names := ""
	for _, w := range got {
		names += w.Name + " "
	}
	if strings.Contains(names, "stdlib") || !strings.Contains(names, "golang.org/x/net") {
		t.Errorf("chosen: %s", names)
	}
}
