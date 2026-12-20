package report

import (
	"strings"
	"testing"
	"time"
)

func TestGrypeDecision(t *testing.T) {
	pin := strings.Repeat("c", 64)
	at := time.Unix(1800000000, 0)
	g := GrypeSnapshot{Scope: "local", Decision: pin, Schema: pin, Compatibility: pin, Database: pin, Reader: GrypeReader, Bytes: 2924519424, Issued: at.Unix(), Expires: at.Unix() + 3600}
	limit := func(x GrypeSnapshot, engine string) int64 {
		return x.DatabaseBudget(engine, "0.122.1", pin, at, at.Add(time.Hour))
	}
	if limit(GrypeSnapshot{}, "grype") != 2<<30 || limit(g, "grype") != g.Bytes || limit(g, "trivy") != 0 {
		t.Fatal("database scope")
	}
	for _, mutate := range []func(*GrypeSnapshot){
		func(x *GrypeSnapshot) { x.Scope = "../local" }, func(x *GrypeSnapshot) { x.Decision = "" }, func(x *GrypeSnapshot) { x.Database = GrypeReader },
		func(x *GrypeSnapshot) { x.Schema = "" }, func(x *GrypeSnapshot) { x.Compatibility = "" }, func(x *GrypeSnapshot) { x.Reader = pin },
		func(x *GrypeSnapshot) { x.Issued++ }, func(x *GrypeSnapshot) { x.Expires++ }, func(x *GrypeSnapshot) { x.Bytes = GrypeCeiling + 512 }, func(x *GrypeSnapshot) { x.Bytes++ },
	} {
		bad := g
		mutate(&bad)
		if limit(bad, "grype") != 0 {
			t.Fatal("accepted mismatched snapshot")
		}
	}
	a := ImageEvidence{Grype: g}
	b := a
	b.Grype.Decision = GrypeReader
	if a.matches(b) {
		t.Fatal("decision substitution")
	}
}
