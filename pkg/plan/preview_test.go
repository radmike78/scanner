package plan

import (
	"strings"
	"testing"
)

func TestSourcePreviews(t *testing.T) {
	base := "FROM registry.example/test/app@sha256:" + strings.Repeat("a", 64) + "\n"
	for _, v := range []struct{ file, eco, name, content string }{
		{"requirements.txt", "pypi", "test", "test==1.0.0\n"},
		{"requirements.lock", "pypi", "test", "extra==3.2.0\ntest==1.0.0\n"},
		{"package.json", "npm", "test", `{"dependencies":{"test": "1.0.0"}}`},
		{"go.mod", "golang", "example.org/test", "module example.org/x\n\ngo 1.25\n\nrequire example.org/test v1.0.0\n"},
		{"pom.xml", "maven", "org.example:test", "<project><dependencies><dependency><groupId>org.example</groupId><artifactId>test</artifactId><version>1.0.0</version></dependency></dependencies></project>"},
		{"pom.xml", "maven", "org.example:test", "<project><modelVersion>4.0.0</modelVersion><groupId>org.billing</groupId><artifactId>checkout</artifactId><version>1.0.0</version><dependencies><dependency><groupId>org.example</groupId><artifactId>test</artifactId><version>1.0.0</version></dependency></dependencies></project>"},
		{"build.gradle", "maven", "org.example:test", "dependencies { implementation 'org.example:test:1.0.0' }"},
		{"Containerfile", "deb", "test", base + "RUN apt-get update && apt-get install -y --no-install-recommends test=1.0.0\n"},
		{"Containerfile", "apk", "test", base + "RUN apk add --no-cache test=1.0.0\n"},
		{"Dockerfile", "rpm", "test", base + "RUN dnf install -y test-1.0.0\n"},
	} {
		t.Run(v.eco+"-"+v.file, func(t *testing.T) {
			before, after := "1.0.0", "1.2.3"
			if v.eco == "golang" {
				before = "v" + before
				after = "v" + after
			}
			input := []byte(v.content)
			src := SourceInput{v.file, fingerprint(input)}
			e := src.Preview(input, v.eco, v.name, before, after)
			at := strings.LastIndex(v.content, before)
			want := v.content[:at] + after + v.content[at+len(before):]
			if e == nil || e.Before != before || e.After != after || e.Offset != at || e.Candidate != fingerprint([]byte(want)) || fingerprint(input) != src.SHA256 {
				t.Fatal(e)
			}
			for _, bad := range []string{before, "0.1.0", "1.2.3\nother", "1.2.3; bad"} {
				if src.Preview(input, v.eco, v.name, before, bad) != nil {
					t.Fatal(bad)
				}
			}
			if src.Preview([]byte(v.content+" "), v.eco, v.name, before, after) != nil {
				t.Fatal("source substitution")
			}
		})
	}
}
func TestAmbiguousInput(t *testing.T) {
	for _, v := range []struct{ name, eco, content string }{
		{"requirements.txt", "pypi", "tool==1.0.0\nTool==1.0.0"},
		{"requirements.txt", "pypi", "# tool==1.0.0"},
		{"requirements.txt", "pypi", "tool==1.0.01"},
		{"requirements.txt", "pypi", "tool==1.0.0\n-r other.txt"},
		{"package.json", "npm", `{"dependencies":{"tool":"1.0.0","tool":"2.0.0"}}`},
		{"package.json", "npm", `{"dependencies":{"tool":"1.0.0"},"overrides":{"tool":"1.0.0"}}`},
		{"package.json", "npm", `{"devDependencies":{"tool":"1.0.0"}}`},
		{"Containerfile", "deb", "FROM test:latest\nRUN apt-get update && apt-get install -y --no-install-recommends tool=1.0.0\n"},
	} {
		data := []byte(v.content)
		if (SourceInput{v.name, fingerprint(data)}).Preview(data, v.eco, "tool", "1.0.0", "1.0.1") != nil {
			t.Fatal(v.name, v.content)
		}
	}
}
func TestSeccompInputs(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	for file, doc := range map[string]string{
		"pod.json":    `{"kind":"Pod","apiVersion":"v1","metadata":{"namespace":"orders"},"spec":{"containers":[{"name":"app","image":"repo/test@` + id + `","securityContext":{"seccompProfile":{"type":"Unconfined"}}}]}}`,
		"values.json": `{"securityContext":{"seccompProfile":{"type":"Unconfined"}}}`,
	} {
		b := []byte(doc)
		src := SourceInput{file, fingerprint(b)}
		if e := src.FilterPreview(b, "orders", "app", id); e == nil || e.Candidate != fingerprint([]byte(strings.Replace(doc, "Unconfined", "RuntimeDefault", 1))) {
			t.Fatal(e)
		}
		if file == "pod.json" && (src.FilterPreview(b, "another", "app", id) != nil || src.FilterPreview(b, "orders", "api", id) != nil || src.FilterPreview(b, "orders", "app", "wrong") != nil) {
			t.Fatal("wrong pod scope")
		}
	}
}
