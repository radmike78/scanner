package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
)

func TestGradleCatalogProjectReview(t *testing.T) {
	p := testSource("maven", "build.gradle.kts", "dependencies { implementation(libs.lab.client) }", "lab:client")
	p.Targets["lab:lib"] = [2]string{"1.0.0", "1.1.0"}
	p.Files["gradle/libs.versions.toml"] = []byte("[versions]\nservice = \"1.0.0\"\n[libraries]\nlab-client = { module = \"lab:client\", version.ref = \"service\" }\n")
	p.Files["gradle.lockfile"] = []byte("lab:client:1.0.0=compileClasspath,runtimeClasspath\nlab:lib:1.0.0=compileClasspath,runtimeClasspath\nempty=\n")
	for key, data := range p.Files {
		p.Hashes[key] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	w := projectCall(t, p, "analyst")
	var review projectReview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &review) != nil || !review.GradleImport ||
		len(review.Files) != 1 || review.Files[0].Name != "gradle/libs.versions.toml" ||
		len(review.LockOnly) != 1 || review.LockOnly["lab:lib"] != p.Targets["lab:lib"] {
		t.Fatal(w.Code, w.Body.String())
	}
	p.Targets["lab:extra"] = [2]string{"1.0.0", "1.1.0"}
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("accepted a change outside the Gradle lock")
	}
}
