// Command prepare issues only the closed public Python example. These are
// historical advisory boundaries for compatibility tests, never support claims.
package main

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"os"

	"github.com/radmike78/scanner/pkg/plan"
)

func main() {
	originals := map[string][]byte{}
	var edits []plan.ChangeSet
	for _, x := range [][4]string{
		{"requirements.in", "requests", "2.32.3", "2.32.4"},
		{"requirements.txt", "certifi", "2024.6.2", "2026.11.20"},
	} {
		data := []byte(x[1] + "==" + x[2] + "\n")
		src := plan.SourceInput{Name: x[0], SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
		originals[src.SHA256] = data
		e := src.Preview(data, "pypi", x[1], x[2], x[3])
		if e == nil {
			panic("invalid dependency preview")
		}
		c := src.Combine(data, []plan.Edit{*e})
		if c == nil {
			panic("invalid source")
		}
		edits = append(edits, *c)
	}
	result, _ := plan.CoordinatePython(originals, edits)
	if result == nil {
		panic("unsafe plan")
	}
	if err := json.MarshalWrite(os.Stdout, result, json.Deterministic(true)); err != nil {
		panic(err)
	}
}
