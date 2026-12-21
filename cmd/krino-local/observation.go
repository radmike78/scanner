package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/report"
)

// Only a digest of the signed snapshot and a verdict for the authorized
// subject leave this endpoint. Other Pods must not enter downloaded reports.
type workloadComparison struct {
	State     string    `json:"state"`
	Captured  time.Time `json:"captured"`
	Relay     string    `json:"relay_spki_sha256"`
	Message   string    `json:"message_sha256"`
	Inventory string    `json:"inventory_sha256"`
}

type observedDeployment struct {
	subject                *report.DeploymentScope
	observer, publisher    string
	start, finish, expires time.Time
}

func (p *projectRequest) deployment(review any, now time.Time) (observedDeployment, bool) {
	var d observedDeployment
	switch v := review.(type) {
	case *report.TrialReview:
		if v.Runtime == nil || v.Runtime.State != "matched" || len(v.Checks) <= v.Missing {
			return d, false
		}
		d.subject, d.observer, d.expires = v.Deployment, v.Observer, v.Expires
		d.finish = v.Observed
		d.start = d.finish.Add(-time.Duration(v.Elapsed) * time.Microsecond)
		if v.Publisher != nil {
			d.publisher = v.Publisher.Signer
		}
	case *report.RouteReview:
		d.subject, d.observer, d.expires = v.Deployment, v.Observer, v.Expires
		for _, c := range v.Checks {
			if c.Sample != nil {
				if d.start.IsZero() {
					d.start = c.Sample.Started
				}
				d.finish = c.Sample.Finished
			}
		}
	default:
		return d, false
	}
	return d, d.subject != nil && d.subject.Cluster == p.Reader && d.subject.Reader == p.ReaderIdentity && d.current(now)
}

func (d observedDeployment) current(now time.Time) bool {
	return now.Before(d.expires) && !d.finish.After(now) && !d.start.Before(now.Add(-5*time.Minute))
}

func (d observedDeployment) compare(snap *kube.ReaderSnapshot, signed kube.ReaderRecord, now time.Time) *workloadComparison {
	s := d.subject
	if !d.current(now) || snap == nil || snap.Scope.Alias != s.Cluster || snap.Scope.Namespace != s.Namespace || snap.Scope.Identity != s.Reader ||
		snap.Scope.SystemUID == "" || snap.Scope.NamespaceUID == "" || snap.Captured.Before(d.finish) || snap.Captured.After(now) || now.Sub(snap.Captured) > time.Minute {
		return nil
	}
	key, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(signed.Key))
	fp := fmt.Sprintf("%x", sha256.Sum256(key))
	if err != nil || fp == d.observer || fp == d.publisher {
		return nil
	}
	inv, err := kube.ReviewInventory(s.Cluster, snap.Inventory)
	if err != nil {
		return nil
	}
	result := &workloadComparison{State: "not found", Captured: snap.Captured, Relay: fp, Message: fmt.Sprintf("%x", sha256.Sum256(signed.Message)), Inventory: inv.SHA256}
	for _, row := range inv.Rows {
		if row.Namespace != s.Namespace {
			return nil
		}
		if row.Group != "regular" || row.Pod != s.Pod || row.Container != s.Container {
			continue
		}
		switch {
		case row.UID != s.UID:
			result.State = "pod replaced"
		case row.State != "running" || !row.Ready:
			result.State = "not ready"
		case row.Conflict || row.Repository != s.Repository || row.Digest != "sha256:"+s.Image ||
			row.Declared != "" && row.Declared != row.Digest:
			result.State = "image unconfirmed"
		default:
			result.State = "matched"
		}
	}
	return result
}

func (p *projectRequest) compareDeployment(w http.ResponseWriter, ctx context.Context, review any) {
	d, ok := p.deployment(review, time.Now())
	if !ok {
		http.Error(w, "Select the reader pinned in both signed inputs and use observations from the last five minutes with matching runtime details. Choose offline review to check older records.", 422)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// RequestRuntime authenticates the relay and its response to this nonce.
	reply, record, err := kube.RequestRuntime(ctx, "/clusters/worker.sock", os.Getenv("KRINO_CLUSTER_PIN"), kube.FreshQuery("refresh", p.Reader, p.ReaderIdentity))
	if err != nil || reply.Failure != "" {
		http.Error(w, "Reader unavailable. Check its approval and connection, or review offline.", 503)
		return
	}
	comparison := d.compare(reply.Snapshot, record, time.Now())
	if comparison == nil {
		http.Error(w, "Cannot confirm the signed reader scope. Check namespace identities, separate signer keys and observation times.", 409)
		return
	}
	switch v := review.(type) {
	case *report.RouteReview:
		send(w, 200, struct {
			*report.RouteReview
			Inventory *workloadComparison `json:"inventory"`
		}{v, comparison})
	case *report.TrialReview:
		send(w, 200, struct {
			*report.TrialReview
			Inventory *workloadComparison `json:"inventory"`
		}{v, comparison})
	}
}
