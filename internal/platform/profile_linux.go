package platform

import (
	"context"
	"github.com/radmike78/scanner/internal/evidencebatch"
)

func adaptiveImport(ctx context.Context, b *evidencebatch.Batch, cap Budget, slots int, size int64, tasks []evidencebatch.Task) error {
	_, _, err := b.RunAdaptive(ctx, cap, slots, size, tasks)
	return err
}
