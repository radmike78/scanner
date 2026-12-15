//go:build !linux

package collect

import (
	"errors"
	"github.com/radmike78/scanner/pkg/asset"
)

func OfflineDirectory(_, _, _ string, _ int64) (*asset.Asset, string, error) {
	return nil, "", errors.New("direct OCI directory inventory requires Linux")
}
