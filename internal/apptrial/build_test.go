package apptrial

import (
	"context"
	"encoding/json/v2"
	"strings"
	"testing"
	"time"
)

func TestCandidateAuthorization(t *testing.T) {
	for _, outcome := range []string{"held", "failed", "cancelled"} {
		t.Run(outcome, func(t *testing.T) {
			now := time.Now().UTC()
			p := &Project{Job: hash([]byte("job")), Expires: now.Add(time.Hour)}
			w, err := New(hash(nil), strings.Repeat("a", 40), func(context.Context, string) ([]byte, error) { panic("unapproved dispatch") })
			if err != nil {
				t.Fatal(err)
			}
			w.project = p
			a, b := hash([]byte("a")), hash([]byte("b"))
			if w.update(Action{"request", w.current.Ticket, "build"}, "analyst", a, now) {
				t.Fatal("no authorization")
			}
			scope := BuildScope{Schema: "krino.build/v1", Job: p.Job, Source: a, Runtime: b, Base: "sha256:" + a,
				Original: "sha256:" + hash([]byte("original application")), Entry: "src/app.py", Nonce: b, Expires: now.Add(time.Minute)}
			raw, _ := json.Marshal(scope)
			committed := false
			build := func(ctx context.Context, ticket string, validate func([]byte) bool) (BuildReceipt, func() error, error) {
				if outcome == "cancelled" {
					<-ctx.Done()
				}
				if outcome == "failed" {
					ticket = b
				}
				return BuildReceipt{b, nil, 0, ticket, hash(raw), a, "sha256:" + b, "sha256:" + a, a, b, 5, 1}, func() error { committed = true; return nil }, nil
			}
			for _, invalid := range []string{scope.Base, "latest", a} {
				invalidScope := scope
				invalidScope.Original = invalid
				changed, _ := json.Marshal(invalidScope)
				if w.EnableBuild(hash(changed), changed, build) == nil {
					t.Fatal("accepted invalid original application manifest")
				}
			}
			bad := scope
			bad.Job = a
			altered, _ := json.Marshal(bad)
			if w.EnableBuild(a, raw, build) == nil || w.EnableBuild(hash(altered), altered, build) == nil || w.EnableBuild(hash(raw), raw, build) != nil {
				t.Fatal("scope validation")
			}
			act := func(op, role, id, ticket, kind string, at time.Time) bool {
				w.mu.Lock()
				defer w.mu.Unlock()
				return w.update(Action{op, ticket, kind}, role, id, at)
			}
			initial := w.current.Ticket
			if !act("request", "analyst", a, initial, "build", now) || !w.current.Until.Equal(scope.Expires) {
				t.Fatal("request")
			}
			pending := w.current.Ticket
			if act("approve", "approver", a, pending, "", now) || act("approve", "approver", b, initial, "", now) || act("approve", "approver", b, pending, "", scope.Expires) || !act("approve", "approver", b, pending, "", now) {
				t.Fatal("two person boundary")
			}
			if outcome == "cancelled" && !act("cancel", "analyst", a, pending, "", now) {
				t.Fatal("cancel")
			}
			for range 200 {
				w.mu.Lock()
				r := w.current
				w.mu.Unlock()
				if r.State == outcome {
					if committed != (outcome == "held") || len(r.Output) > 0 != committed || r.Build == nil || r.Build.Original != scope.Original || r.BuildPin != hash(raw) {
						t.Fatal("incorrect signed fields")
					}
					if !act("clear", "approver", b, pending, "", now) || act("request", "analyst", a, w.current.Ticket, "build", now) {
						t.Fatal("replay")
					}
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Fatal("missing terminal state")
		})
	}
}
