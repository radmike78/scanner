package main

import (
	"strings"
	"testing"
	"time"
)

func TestServiceChecks(t *testing.T) {
	const local = `{"kind":"local","state":"stopped","name":"local"}`
	const remote = `{"kind":"clair","state":"ready","name":"east"}`
	now := time.Now()
	for _, input := range []string{"[]", "[" + remote + "]", "[" + local + "," + remote + "," + remote + "]", strings.Repeat(" ", 4097),
		"[" + local + "," + strings.Replace(remote, "east", "<bad>", 1) + "]",
		"[" + local + "," + strings.Replace(remote, "ready", "scanned", 1) + "]",
		"[" + local + "," + strings.Replace(remote, "{", `{"url":"private",`, 1) + "]"} {
		if _, err := encodeServices(strings.NewReader(input), now); err == nil {
			t.Fatal("accepted invalid service metadata")
		}
	}
	if _, err := encodeServices(strings.NewReader("["+local+","+remote+"]"), now); err != nil {
		t.Fatal(err)
	}
}
