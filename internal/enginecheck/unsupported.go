//go:build !linux || !amd64

package enginecheck

import "context"

func checkVersion(context.Context, Options, *probe, *Result) string { return "unsupported" }

func applyHostLimits(*Options) {}
