package apptrial

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClosedExercise(t *testing.T) {
	started := make(chan string, 1)
	w, err := New(strings.Repeat("1", 64), strings.Repeat("2", 40), func(ctx context.Context, kind string) ([]byte, error) {
		started <- kind
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(role, id, op, ticket, sample string, code int) Record {
		t.Helper()
		method := "POST"
		if op == "" {
			method = "GET"
		}
		data, e := json.Marshal(Action{op, ticket, sample})
		if e != nil {
			t.Fatal(e)
		}
		req := httptest.NewRequest(method, "/session", bytes.NewReader(data))
		req.Header.Set("X-Role", role)
		req.Header.Set("X-Actor", hash([]byte(id)))
		out := httptest.NewRecorder()
		w.ServeHTTP(out, req)
		if out.Code != code {
			t.Fatalf("%s got %d", op, out.Code)
		}
		if code != 200 {
			return Record{}
		}
		var env Envelope
		if json.Unmarshal(out.Body.Bytes(), &env) != nil {
			t.Fatal("envelope")
		}
		r, ok := Verify(env, w.Pin())
		if !ok {
			t.Fatal("signature")
		}
		env.Payload[0] ^= 1
		if _, ok = Verify(env, w.Pin()); ok {
			t.Fatal("changed payload")
		}
		return r
	}
	get := func() Record { return call("analyst", "A", "", "", "", 200) }
	initial := get()
	call("approver", "B", "request", initial.Ticket, "node", 409)
	call("analyst", "A", "request", initial.Ticket, "foreign", 409)
	pending := call("analyst", "A", "request", initial.Ticket, "node", 200)
	call("approver", "B", "approve", initial.Ticket, "", 409)
	call("analyst", "A", "approve", pending.Ticket, "", 409)
	call("approver", "A", "approve", pending.Ticket, "", 409)
	if call("approver", "B", "approve", pending.Ticket, "", 200).State != "running" {
		t.Fatal("missing start")
	}
	if <-started != "node" {
		t.Fatal("wrong fixture")
	}
	call("approver", "B", "approve", pending.Ticket, "", 409)
	call("analyst", "A", "cancel", pending.Ticket, "", 200)
	deadline := time.Now().Add(2 * time.Second)
	for get().State != "cancelled" {
		if time.Now().After(deadline) {
			t.Fatal("cancel timeout")
		}
		time.Sleep(time.Millisecond)
	}
	fresh := call("approver", "B", "clear", pending.Ticket, "", 200)
	call("analyst", "A", "request", initial.Ticket, "node", 409)
	p := call("analyst", "A", "request", fresh.Ticket, "java", 200)
	w.current.Until = time.Now().Add(-time.Second)
	call("approver", "B", "approve", p.Ticket, "", 409)
	if get().State != "expired" {
		t.Fatal("approval window")
	}
}
func TestNoFalseClosure(t *testing.T) {
	p := func(b byte) string {
		h := hash([]byte{b})
		return fmt.Sprintf(`{"passed":true,"transactions":4,"artifact_sha256":"%s","lock_sha256":"%s"}`, h, h)
	}
	a, b := p(1), p(2)
	receipt := fmt.Sprintf(`{"schema":"krino.node-trial/v1","scenario":"candidate","disposition":"held","release_authorized":false,"independently_qualified":false,"phases":{"original":%s,"candidate":%s,"restart":%s,"recovery":%s}}`, a, b, b, a)
	if !validResult([]byte(receipt), "node") {
		t.Fatal("valid controlled response")
	}
	for _, bad := range []string{strings.ReplaceAll(receipt, "false", "true"), strings.Replace(receipt, a, b, 1), strings.Replace(receipt, "true", "false", 1), "{}"} {
		if validResult([]byte(bad), "node") {
			t.Fatal("invalid result")
		}
	}
}
