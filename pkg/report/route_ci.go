package report

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"maps"
	"time"
)

func (p routePlan) receiptSchema() string {
	if p.Implementations != nil {
		return "krino.route-results/v2"
	}
	return "krino.route-results/v1"
}

// The CI harness measures these independently of the authorized plan.
type routeInventory struct {
	Schema          string            `json:"schema"`
	Application     string            `json:"application"`
	Revision        string            `json:"revision_sha256"`
	Implementations map[string]string `json:"implementations"`
	Deployment      *DeploymentScope  `json:"deployment,omitempty"`
}

type ownerChallenge struct {
	ID    string `json:"id"`
	Nonce string `json:"nonce"`
}

type ownerReply struct {
	ID             string `json:"id"`
	Nonce          string `json:"nonce"`
	Implementation string `json:"implementation_sha256"`
	Status         int    `json:"status,omitempty"`
	Audited        *bool  `json:"audited,omitempty"`
	Failure        string `json:"failure,omitempty"`
}

// ObserveRouteCI connects an application owner's existing local status
// reporters to the ObserveRoutes scheduler. The owner receives only an ID
// and a fresh challenge. The input stream cannot name a target or command.
// Callers must supply one dedicated pair of channels per run and keep the
// output channel open until return. No application code enters this process.
func ObserveRouteCI(ctx context.Context, policy []byte, pin string, inventory []byte, requests chan<- []byte, outcomes <-chan []byte) ([]byte, error) {
	var host routeInventory
	if requests == nil || outcomes == nil || len(inventory) > 16<<10 || checkComplexity(inventory) != nil ||
		json.Unmarshal(inventory, &host, json.RejectUnknownMembers(true)) != nil || host.Schema != "krino.route-ci/v1" {
		return nil, invalidRouteReview
	}
	p, err := loadRoutePlan(policy, pin, time.Now())
	if err != nil || p.Schema != "krino.routes/v2" || p.Application != host.Application ||
		host.Revision != p.Revision || !maps.Equal(host.Implementations, p.Implementations) || !p.Deployment.matches(host.Deployment) {
		return nil, invalidRouteReview
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	tests := make(map[string]RouteTest, len(p.Cases))
	for _, c := range p.Cases {
		tests[c.ID] = func(testCtx context.Context) (RouteObservation, error) {
			var challenge [32]byte
			rand.Read(challenge[:])
			nonce := hex.EncodeToString(challenge[:])
			message, err := json.Marshal(ownerChallenge{ID: c.ID, Nonce: nonce})
			if err != nil {
				stop()
				return RouteObservation{}, invalidRouteReview
			}
			select {
			case requests <- message:
			case <-testCtx.Done():
				return RouteObservation{}, testCtx.Err()
			}
			select {
			case <-testCtx.Done():
				return RouteObservation{}, testCtx.Err()
			case b, ok := <-outcomes:
				var answer ownerReply
				if !ok || len(b) > 1024 || checkComplexity(b) != nil || json.Unmarshal(b, &answer, json.RejectUnknownMembers(true)) != nil ||
					answer.ID != c.ID || answer.Nonce != nonce || answer.Implementation != host.Implementations[c.ID] ||
					(answer.Failure == "" && (answer.Status < 200 || answer.Status > 599)) ||
					(answer.Failure != "" && (answer.Failure != "error" || answer.Status != 0 || answer.Audited != nil)) {
					// Wrong session, unapproved implementation or unexpected fields
					// invalidate the whole run. Do not admit any more cases.
					stop()
					return RouteObservation{}, invalidRouteReview
				}
				if answer.Failure != "" {
					return RouteObservation{}, invalidRouteReview
				}
				return RouteObservation{Status: answer.Status, Audited: answer.Audited}, nil
			}
		}
	}
	return observeRoutes(ctx, policy, pin, host.Revision, tests, host.Deployment, host.Implementations)
}
