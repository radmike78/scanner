package report

import (
	"encoding/json/v2"
	"testing"
	"time"
)

func TestExceptionLimits(t *testing.T) {
	var p ExceptionPolicy
	for _, raw := range []string{`null`, `{}`, `{"maximum_days":null}`, `{"maximum_days":-1}`, `{"maximum_days":7,"applications":{"api":8}}`, `{"maximum_days":7,"priorities":{"unreviewed":3}}`, `{"maximum_days":3,"assets":{"id":-1}}`, `{"maximum_days":7,"maximum_days":90}`, `{"maximum_days":3,"extra":true}`} {
		if json.Unmarshal([]byte(raw), &p) == nil {
			t.Fatal("accepted invalid policy", raw)
		}
	}
	if err := json.Unmarshal([]byte(`{"maximum_days":45,"applications":{"api":30},"assets":{"prod":5},"priorities":{"High":7,"Urgent":0}}`), &p); err != nil {
		t.Fatal(err)
	}
	id := Identity{App: "api", Asset: "prod"}
	if p.Days(id, "High") != 5 || p.Days(id, "Urgent") != 0 || p.Days(id, "bogus") != 0 {
		t.Fatal("priority or asset cap lost")
	}
	id.Asset = "dev"
	if p.Days(id, "High") != 7 || p.Days(id, "Routine") != 30 {
		t.Fatal("application or priority cap lost")
	}
	at := time.Date(2028, 2, 28, 23, 59, 59, 0, time.UTC)
	if !InExceptionWindow(2, at, "2028-02-29") || InExceptionWindow(2, at, "2028-03-01") || InExceptionWindow(2, at, "2028-02-27") || InExceptionWindow(0, at, "2028-02-28") {
		t.Fatal("UTC inclusive date")
	}
}
