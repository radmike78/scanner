package report

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"maps"
	"slices"
	"time"
)

// Route tests are application-owned in-process test callbacks. There is no
// network client, target URL, arbitrary command, or payload in this interface.
type routeCase struct {
	ID       string `json:"id"`
	Route    string `json:"route"`
	Control  string `json:"control"`
	Expected int    `json:"expected_status"`
	Audit    bool   `json:"require_audit"`
}
type routePlan struct {
	Implementations map[string]string `json:"implementations,omitempty"`
	Deployment      *DeploymentScope  `json:"deployment,omitempty"`
	Schema          string            `json:"schema"`
	Application     string            `json:"application"`
	Revision        string            `json:"revision_sha256"`
	Basis           string            `json:"basis"`
	Public          string            `json:"observer_pem"`
	Issued          time.Time         `json:"issued"`
	Expires         time.Time         `json:"expires"`
	Cases           []routeCase       `json:"cases"`
}
type routeSample struct {
	ID       string    `json:"id"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Status   int       `json:"status,omitempty"`
	Audited  *bool     `json:"audited,omitempty"`
	Failure  string    `json:"failure,omitempty"`
}
type routeReceipt struct {
	Implementations map[string]string `json:"implementations,omitempty"`
	Deployment      *DeploymentScope  `json:"deployment,omitempty"`
	Schema          string            `json:"schema"`
	Plan            string            `json:"plan_sha256"`
	Revision        string            `json:"revision_sha256"`
	Results         []routeSample     `json:"results"`
}
type routeCheck struct {
	Implementation string `json:"implementation_sha256,omitempty"`
	routeCase
	State     string       `json:"state"`
	Sample    *routeSample `json:"sample,omitempty"`
	Guidance  string       `json:"guidance"`
	Reference string       `json:"reference"`
}
type RouteReview struct {
	Deployment  *DeploymentScope `json:"deployment,omitempty"`
	Application string           `json:"application"`
	Revision    string           `json:"revision_sha256"`
	Basis       string           `json:"basis"`
	Plan        string           `json:"plan_sha256"`
	Receipt     string           `json:"receipt_sha256"`
	Observer    string           `json:"observer_spki_sha256"`
	Expires     time.Time        `json:"expires"`
	Matched     int              `json:"matched"`
	Missing     int              `json:"missing"`
	Checks      []routeCheck     `json:"checks"`
	Untested    []string         `json:"untested"`
}

var invalidRouteReview = errors.New("route contract, revision, result, time or observer signature rejected")

// Missing categories stay explicit even if every supplied case matches.
var routeRules = map[string]struct {
	statuses  []int
	advice    string
	reference string
}{
	"authentication": {[]int{401, 403}, "Require a valid session before serving private data. Verify the identity check using disposable accounts.", "OWASP A07:2021 · API2:2023"},
	"ownership":      {[]int{403, 404}, "Enforce record ownership and tenant scope before retrieval. Repeat both the owner and denied cases.", "OWASP A01:2021 · API1:2023"},
	"role":           {[]int{403, 404}, "Check the caller's permission on this operation. Retest a permitted role and a denied role.", "OWASP A01:2021 · API5:2023"},
	"validation":     {[]int{400, 415, 422}, "Validate types, bounds and accepted fields before processing. Confirm rejected input leaves state unchanged.", "OWASP A03:2021 · CWE-20"},
	"budget":         {[]int{413, 429}, "Enforce the configured size or request budget before allocating expensive resources. Recheck ordinary traffic.", "OWASP API4:2023"},
	"properties":     {[]int{400, 403, 422}, "Use an allowlist of writable properties per identity. Confirm restricted fields remain unchanged with a disposable record.", "OWASP API3:2023 · A01:2021"},
	"workflow":       {[]int{403, 409, 429}, "Enforce authorized business transitions and operation budgets. Confirm correct transitions remain available.", "OWASP API6:2023 · A04:2021"},
	"upstream":       {[]int{502, 503, 504}, "Validate upstream results and fail safely on unavailable dependencies. Repeat the operation with a healthy local test double.", "OWASP API10:2023 · A08:2021"},
	"normal":         {[]int{200, 201, 202, 204}, "Restore intended access without expanding rights. Verify the transaction and its contents separately.", "Application functional control"},
}

func loadRoutePlan(raw []byte, pin string, now time.Time) (routePlan, error) {
	var p routePlan
	if !validDigest(pin) || len(raw) > 64<<10 || contextHash(raw) != pin || checkComplexity(raw) != nil || json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil ||
		!p.Deployment.valid(p.Basis) || (p.Schema != "krino.routes/v1" && p.Schema != "krino.routes/v2") || !workloadLabel.MatchString(p.Application) || !validDigest(p.Revision) ||
		p.Basis != "synthetic" && p.Basis != "lab" || p.Issued.IsZero() || p.Issued.After(now) || !now.Before(p.Expires) || p.Expires.Sub(p.Issued) > 24*time.Hour ||
		len(p.Public) == 0 || len(p.Public) > 4096 || len(p.Cases) == 0 || len(p.Cases) > 20 {
		return p, invalidRouteReview
	}
	if p.Schema == "krino.routes/v2" {
		if len(p.Implementations) != len(p.Cases) {
			return p, invalidRouteReview
		}
	} else if p.Implementations != nil {
		return p, invalidRouteReview
	}
	block, rest := pem.Decode([]byte(p.Public))
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 || string(pem.EncodeToMemory(block)) != p.Public {
		return p, invalidRouteReview
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if _, ok := key.(ed25519.PublicKey); err != nil || !ok {
		return p, invalidRouteReview
	}
	seen := map[string]bool{}
	for _, c := range p.Cases {
		if p.Implementations != nil && !validDigest(p.Implementations[c.ID]) || seen[c.ID] || !trialID.MatchString(c.ID) || !workloadLabel.MatchString(c.Route) || !slices.Contains(routeRules[c.Control].statuses, c.Expected) {
			return p, invalidRouteReview
		}
		seen[c.ID] = true
	}
	return p, nil
}

// RouteObservation is the entire permitted projection of a local test.
// Audited is nil if logging was not observed, never an implicit pass.
type RouteObservation struct {
	Status  int
	Audited *bool
}

// RouteTest is registered by the application owner for one approved case.
// The harness must be isolated, honor cancellation and use disposable data.
type RouteTest func(context.Context) (RouteObservation, error)

// ObserveRoutes invokes only callbacks explicitly admitted by the test host.
// Revision and pin must be supplied independently of the uploaded plan.
// Sign the returned bytes outside the application process. No key enters it.
func ObserveRoutes(ctx context.Context, policy []byte, pin, revision string, tests map[string]RouteTest) ([]byte, error) {
	return observeRoutes(ctx, policy, pin, revision, tests, nil, nil)
}

// ObserveDeployedRoutes requires a separate, owner-observed runtime identity.
// The contract cannot select or reach a cluster, workload or test callback.
func ObserveDeployedRoutes(ctx context.Context, policy []byte, pin, revision string, tests map[string]RouteTest, observed DeploymentScope) ([]byte, error) {
	return observeRoutes(ctx, policy, pin, revision, tests, &observed, nil)
}

func observeRoutes(ctx context.Context, policy []byte, pin, revision string, tests map[string]RouteTest, observed *DeploymentScope, implementations map[string]string) ([]byte, error) {
	p, err := loadRoutePlan(policy, pin, time.Now())
	if err != nil || !maps.Equal(p.Implementations, implementations) || !p.Deployment.matches(observed) || revision != p.Revision || len(tests) != len(p.Cases) {
		return nil, invalidRouteReview
	}
	for _, c := range p.Cases {
		if tests[c.ID] == nil {
			return nil, invalidRouteReview
		}
	}
	ctx, cancel := context.WithDeadline(ctx, p.Expires)
	defer cancel()
	run := routeReceipt{Deployment: observed, Implementations: p.Implementations, Schema: p.receiptSchema(), Plan: pin, Revision: revision}
	for i, c := range p.Cases {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sample := routeSample{ID: c.ID, Started: time.Now().UTC()}
		if sample.Started.Before(p.Issued) || !sample.Started.Before(p.Expires) {
			return nil, invalidRouteReview
		}
		testCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		type outcome struct {
			result RouteObservation
			err    error
		}
		done := make(chan outcome, 1)
		go func() { v, e := tests[c.ID](testCtx); done <- outcome{v, e} }()
		select {
		case <-testCtx.Done():
			sample.Failure = "timeout"
		case got := <-done:
			switch {
			case testCtx.Err() != nil:
				sample.Failure = "timeout"
			case got.err != nil || got.result.Status < 200 || got.result.Status > 599:
				sample.Failure = "error"
			default:
				sample.Status = got.result.Status
				sample.Audited = got.result.Audited
			}
		}
		stop()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sample.Finished = time.Now().UTC()
		if sample.Finished.Sub(sample.Started) >= 2*time.Second {
			sample.Failure = "timeout"
			sample.Status = 0
			sample.Audited = nil
		}
		run.Results = append(run.Results, sample)
		// Never start another callback after the timeout. The parent test job
		// must tear down the process if a callback did not honor cancellation.
		if sample.Failure == "timeout" {
			break
		}
	}
	return json.Marshal(run)
}

// ReviewRoutes authenticates supplied bytes before interpreting any results.
func ReviewRoutes(policy, raw, signature []byte, pin string, now time.Time) (*RouteReview, error) {
	p, err := loadRoutePlan(policy, pin, now)
	if err != nil || len(signature) != 88 || len(raw) > 64<<10 {
		return nil, invalidRouteReview
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(string(signature))
	if err != nil {
		return nil, invalidRouteReview
	}
	_, key, err := authenticate(bytes.NewReader(raw), bytes.NewReader(sig), bytes.NewBufferString(p.Public), 64<<10)
	var run routeReceipt
	if err != nil || checkComplexity(raw) != nil || json.Unmarshal(raw, &run, json.RejectUnknownMembers(true)) != nil || run.Schema != p.receiptSchema() || !maps.Equal(run.Implementations, p.Implementations) || run.Plan != pin || !p.Deployment.matches(run.Deployment) || run.Revision != p.Revision || run.Results == nil || len(run.Results) > len(p.Cases) {
		return nil, invalidRouteReview
	}
	r := &RouteReview{Deployment: p.Deployment, Application: p.Application, Revision: p.Revision, Basis: p.Basis, Plan: pin, Receipt: contextHash(raw), Observer: key, Expires: p.Expires, Untested: []string{}}
	next := p.Issued
	checked := map[string]bool{}
	for i, c := range p.Cases {
		rule := routeRules[c.Control]
		check := routeCheck{Implementation: p.Implementations[c.ID], routeCase: c, State: "missing", Reference: rule.reference, Guidance: "No observation. Repeat the authorized test before making a decision."}
		if i >= len(run.Results) {
			r.Missing++
			r.Checks = append(r.Checks, check)
			continue
		}
		s := run.Results[i]
		duration := s.Finished.Sub(s.Started)
		if s.ID != c.ID || s.Started.Before(next) || duration < 0 || s.Finished.After(now) || !s.Finished.Before(p.Expires) {
			return nil, invalidRouteReview
		}
		next = s.Finished.Add(100 * time.Millisecond)
		check.Sample = &s
		if s.Failure != "" {
			if duration >= 2*time.Second && s.Failure != "timeout" || s.Status != 0 || s.Audited != nil || s.Failure != "error" && s.Failure != "timeout" || s.Failure == "timeout" && i != len(run.Results)-1 {
				return nil, invalidRouteReview
			}
			check.State = s.Failure
			check.Guidance = "No valid response was recorded. Investigate the test failure before repeating in isolation."
		} else {
			if s.Status < 200 || s.Status > 599 || duration >= 2*time.Second {
				return nil, invalidRouteReview
			}
			checked[c.Control] = true
			check.Guidance = ""
			check.State = "matched"
			if s.Status != c.Expected {
				check.State = "mismatch"
				check.Guidance = rule.advice
			}
			if c.Audit && (s.Audited == nil || !*s.Audited) {
				if check.State == "matched" {
					check.State = "audit-review"
				}
				check.Reference += " · OWASP A09:2021"
				if check.Guidance != "" {
					check.Guidance += " "
				}
				check.Guidance += "An expected audit event was not confirmed. Verify access decisions are recorded without credentials or sensitive content."
			}
			if check.State == "matched" {
				r.Matched++
			}
		}
		r.Checks = append(r.Checks, check)
	}
	for name := range routeRules {
		if !checked[name] {
			r.Untested = append(r.Untested, name)
		}
	}
	slices.Sort(r.Untested)
	return r, nil
}
