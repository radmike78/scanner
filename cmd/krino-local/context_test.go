package main

import (
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

func TestContextRequiresAuthorizedLink(t *testing.T) {
	now := time.Now()
	id := "01000000-0000-0000-0000-000000000001"
	req := httptest.NewRequest("GET", "/local/linked/"+id+"/"+id+"/assessment.json?tenant=other", nil)
	s := localService{contextRoot: t.TempDir()}
	p := new(report.Portfolio)
	s.interpret(req, p, now)
	if p.ContextNotice != "" || p.Workload != nil {
		t.Fatal("URL conferred authority")
	}
	l := platform.ImageLink{ID: id, Due: now.Add(time.Hour)}
	s.interpret(req.WithContext(withImage(req.Context(), l)), p, now)
	if p.ContextNotice != "Historical mapping. Reassess the current deployment." {
		t.Fatal(p.ContextNotice)
	}
	l.Current = true
	if err := os.WriteFile(s.contextRoot+"/"+id+".current", []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	s.interpret(req.WithContext(withImage(req.Context(), l)), p, now)
	if p.ContextNotice != "Workload evidence missing, expired or inconsistent. Refresh and revalidate." || p.Workload != nil {
		t.Fatal(p.ContextNotice)
	}
}
