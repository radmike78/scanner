//go:build !linux

package main

import "github.com/radmike78/scanner/internal/automation"

func qualifiedTrial(string, string, string) (*automation.Receipt, *trialReview, error) {
	return nil, nil, failure("guest qualification requires Linux")
}
