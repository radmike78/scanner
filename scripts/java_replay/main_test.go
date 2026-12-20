package main

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"github.com/radmike78/scanner/pkg/plan"
	"strings"
	"testing"
	"time"
)

func TestReplay(t *testing.T) {
	now := time.Unix(1_790_000_000, 0)
	original := []byte("<project><dependencies><dependency><groupId>lab</groupId><artifactId>thing</artifactId><version>1.0.0</version></dependency></dependencies></project>")
	files := map[string][]byte{"pom.xml": original}
	targets := map[string][2]string{"lab:thing": {"1.0.0", "1.0.1"}}
	p, _, err := plan.CoordinateJava(files, targets)
	if err != nil {
		t.Fatal(err)
	}
	r := review{Tool: "Maven", Kind: "maven", Inputs: map[string]string{"pom.xml": p.Inputs[0].SHA256}, Targets: targets, Files: p.Files, Research: strings.Repeat("a", 64), Expires: now.Add(time.Hour), Maven: []string{"D lab:thing:1.0.0\n", "D lab:thing:1.0.1\n"}}
	submit := func(allowed bool) {
		t.Helper()
		data, err := json.Marshal(job{r, files, map[string][2]string{"lab:thing:1.0.0": {r.Research, r.Research}}})
		if err != nil {
			t.Fatal(err)
		}
		result, err := prepare(data, fmt.Sprintf("%x", sha256.Sum256(data)), now)
		if allowed != (err == nil) || allowed && result.Requests["pom.xml"][0] != r.Maven[0] {
			t.Fatal("unexpected decision", err)
		}
		if _, err = prepare(data, "", now); err == nil {
			t.Fatal("empty digest accepted")
		}
	}
	submit(true)
	r.Maven[0] = "D lab:thing:1.0.2\n"
	submit(false)
	r.Maven[0] = "D lab:thing:1.0.0\n"
	r.Files[0].Edits[0].Offset++
	submit(false)
	r.Files[0].Edits[0].Offset--
	r.Expires = now
	submit(false)
}
