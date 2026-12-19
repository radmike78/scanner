//go:build !linux

package main

import "context"

func transfer(context.Context) error { return failure("approved OCI transfer requires Linux") }
