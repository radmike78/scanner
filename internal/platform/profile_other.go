//go:build !linux

package platform

import (
	"context"
	"github.com/radmike78/scanner/internal/evidencebatch"
)

func adaptiveImport(ctx context.Context, b *evidencebatch.Batch, cap Budget, _ int, _ int64, tasks []evidencebatch.Task) error {
	_, err := b.Run(ctx, cap, 1, tasks)
	return err
}
