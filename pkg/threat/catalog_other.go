//go:build !linux

package threat

import (
	"context"
	"errors"
)

func CacheCatalogs(context.Context, string, string, string) (string, string, error) {
	return "", "", errors.New("use a Linux staging host for connected catalog acquisition")
}
