package main

import "github.com/radmike78/scanner/internal/automation"

func qualifiedTrial(dir, profile, fleetPin string) (*automation.Receipt, *trialReview, error) {
	q, err := automation.Qualify(dir, profile)
	if err != nil || q.ExecutorKey == fleetPin || q.AssessorKey == fleetPin {
		return nil, nil, failure("independent trial evidence required")
	}
	return &q.Receipt, &trialReview{q.State, q.Classification, q.Application, q.Recovery, q.Holds}, nil
}
