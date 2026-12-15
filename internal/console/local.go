package console

import (
	"context"
	"encoding/json/v2"
)

// LocalReview reuses the ledger for the isolated local evaluation tenant.
// Its credential fingerprints are local session identifiers, never certificate
// identities. Nothing here registers routes on the enterprise console.
func LocalReview(ctx context.Context, backend ReviewBackend, role, fingerprint string, change []byte) (Session, *Event, error) {
	if backend == nil || !LocalReviewer(role, fingerprint) {
		return Session{}, nil, errAuthorization
	}
	actor := member{ID: "local-" + role, Role: role, Key: fingerprint}
	ws, err := localWorkspace(ctx, backend)
	if err != nil {
		return Session{}, nil, err
	}
	if change != nil {
		var d decision
		if len(change) > 4096 || json.Unmarshal(change, &d, json.RejectUnknownMembers(true)) != nil {
			return Session{}, nil, errTransition
		}
		e, err := ws.commit(ctx, actor, d, func() bool { return ctx.Err() == nil })
		if err != nil {
			return Session{}, nil, err
		}
		return Session{}, &e, nil
	}
	history, ok := ws.history()
	if !ok {
		return Session{}, nil, errStore
	}
	return Session{Local: true, Tenant: "local", Actor: actor.ID, Role: role, History: history, Analysts: ws.analysts}, nil, nil
}

func LocalReviewer(role, fingerprint string) bool {
	return keyPattern.MatchString(fingerprint) && (role == "analyst" || role == "approver")
}

func localWorkspace(ctx context.Context, backend ReviewBackend) (*workspace, error) {
	return loadWorkspaceContext(ctx, tenant{ID: "local", backend: backend, Members: []member{{ID: "local-analyst", Role: "analyst"}}}, "")
}
