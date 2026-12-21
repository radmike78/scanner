package report

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRouteAuthorization(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	revision := strings.Repeat("a", 64)
	plan := routePlan{Schema: "krino.routes/v1", Application: "billing", Basis: "lab", Revision: revision, Public: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), Issued: now.Add(-time.Minute), Expires: now.Add(time.Hour),
		Cases: []routeCase{{"invoice", "invoices", "authentication", 401, true}, {"verify", "invoices", "normal", 200, true}, {"role", "settings", "role", 403, false}, {"offline", "download", "normal", 200, false}}}
	encode := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	policy := encode(plan)
	pin := contextHash(policy)
	sign := func(raw []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))) }
	// Exercise a local, application-owned handler entirely in memory.
	calls := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("X-Example-User") == "" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("private-customer-data"))
	})
	run := func(signedIn, audited bool) RouteTest {
		return func(ctx context.Context) (RouteObservation, error) {
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/billing", nil)
			if signedIn {
				req.Header.Set("X-Example-User", "private-customer-data")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return RouteObservation{Status: rec.Code, Audited: &audited}, nil
		}
	}
	tests := map[string]RouteTest{"invoice": run(false, true), "verify": run(true, false), "role": run(true, true), "offline": func(context.Context) (RouteObservation, error) {
		return RouteObservation{}, errors.New("private-customer-data")
	}}
	if _, e := ObserveRoutes(t.Context(), policy, pin, pin, tests); e == nil {
		t.Fatal("revision")
	}
	if _, e := ObserveRoutes(t.Context(), policy, revision, revision, tests); e == nil {
		t.Fatal("plan")
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, e := ObserveRoutes(ctx, policy, pin, revision, tests); e == nil || calls != 0 {
		t.Fatal("cancellation")
	}
	data, e := ObserveRoutes(t.Context(), policy, pin, revision, tests)
	if e != nil || strings.Contains(string(data), "private") || calls != 3 {
		t.Fatal(e, calls)
	}
	report, e := ReviewRoutes(policy, data, sign(data), pin, time.Now())
	if e != nil || report.Matched != 1 || report.Missing != 0 || len(report.Untested) != len(routeRules)-3 || report.Checks[1].State != "audit-review" || report.Checks[2].State != "mismatch" || report.Checks[3].State != "error" || strings.Contains(string(encode(report)), "private") {
		t.Fatal(e, report)
	}
	for _, tc := range []struct {
		raw, sig []byte
		pin      string
		at       time.Time
	}{{append(data, ' '), sign(data), pin, time.Now()}, {data, sign(data), revision, time.Now()}, {data, sign(data), pin, plan.Expires}} {
		if _, err := ReviewRoutes(policy, tc.raw, tc.sig, tc.pin, tc.at); err == nil {
			t.Fatal("substitution or expiry accepted")
		}
	}
	for _, bad := range []func(*routeReceipt){
		func(r *routeReceipt) { r.Results[1].Started = r.Results[0].Finished },
		func(r *routeReceipt) { r.Results[0].ID = "outside" },
		func(r *routeReceipt) { r.Results[0].Failure = "timeout" },
		func(r *routeReceipt) { r.Results[1].Status = 0 },
		func(r *routeReceipt) { r.Results[0].Finished = now.Add(10 * time.Minute) },
		func(r *routeReceipt) { r.Revision = pin },
	} {
		var r routeReceipt
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		bad(&r)
		altered := encode(r)
		if _, err := ReviewRoutes(policy, altered, sign(altered), pin, time.Now()); err == nil {
			t.Fatal("invalid signed observation accepted")
		}
	}
	var r routeReceipt
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	r.Results = r.Results[:1]
	subset := encode(r)
	if result, e := ReviewRoutes(policy, subset, sign(subset), pin, time.Now()); e != nil || result.Missing != 3 {
		t.Fatal("absent samples")
	}

	// Stop the run on timeout. A missing observation is never a successful denial.
	tests["invoice"] = func(ctx context.Context) (RouteObservation, error) {
		<-ctx.Done()
		return RouteObservation{}, ctx.Err()
	}
	interrupted, e := ObserveRoutes(t.Context(), policy, pin, revision, tests)
	if e != nil {
		t.Fatal(e)
	}
	decision, e := ReviewRoutes(policy, interrupted, sign(interrupted), pin, time.Now())
	if e != nil || decision.Matched != 0 || decision.Missing != 3 || decision.Checks[0].State != "timeout" || calls != 3 {
		t.Fatal("timeout did not stop execution", e, decision)
	}

	plan.Deployment = testDeployment()
	plan.Cases = plan.Cases[:1]
	policy = encode(plan)
	pin = contextHash(policy)
	tests = map[string]RouteTest{"invoice": run(false, true)}
	target := *plan.Deployment
	target.UID = "another-pod"
	if _, e := ObserveRoutes(t.Context(), policy, pin, revision, tests); e == nil {
		t.Fatal("missing required identity")
	}
	if _, e := ObserveDeployedRoutes(t.Context(), policy, pin, revision, tests, target); e == nil || calls != 3 {
		t.Fatal("wrong pod reached tests")
	}
	evidence, e := ObserveDeployedRoutes(t.Context(), policy, pin, revision, tests, *plan.Deployment)
	if e != nil {
		t.Fatal(e)
	}
	accepted, e := ReviewRoutes(policy, evidence, sign(evidence), pin, time.Now())
	if e != nil || accepted.Matched != 1 || !accepted.Deployment.matches(plan.Deployment) {
		t.Fatal(e, accepted)
	}
	other := []byte(strings.Replace(string(evidence), "12345", "12346", 1))
	if _, e := ReviewRoutes(policy, other, sign(other), pin, time.Now()); e == nil {
		t.Fatal("signed observation for wrong Pod accepted")
	}
}
