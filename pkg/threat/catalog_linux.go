package threat

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/radmike78/scanner/internal/fileguard"
)

const maxCatalog = 128 << 20

// CacheCatalogs fetches only explicitly pinned, fixed public feeds. It
// retains the original bytes for the independent reviewer. The existing
// offline reader still has to verify publication, freshness and content.
func CacheCatalogs(ctx context.Context, directory, kev, epss string) (string, string, error) {
	return cacheCatalogs(ctx, directory, kev, epss, open)
}

func cacheCatalogs(ctx context.Context, directory, kev, epss string, fetch func(context.Context, string) (io.ReadCloser, error)) (string, string, error) {
	if !filepath.IsAbs(directory) || kev == "" && epss == "" || kev != "" && !rawPin.MatchString(kev) || epss != "" && !rawPin.MatchString(epss) || kev == epss {
		return "", "", mismatch
	}
	root, err := fileguard.LocalRoot(directory, true)
	if err != nil {
		return "", "", errors.New("expected a private catalog directory")
	}
	defer root.Close()
	var paths [2]string
	for i, item := range []struct{ name, source, pin string }{{"kev", KEVURL, kev}, {"epss", EPSSURL, epss}} {
		if item.pin == "" {
			continue
		}
		name := item.name + "-" + item.pin
		if err := cacheOne(ctx, root, name, item.pin, item.source, fetch); err != nil {
			return "", "", fmt.Errorf("%s catalog unavailable, cancelled or inconsistent with approval", item.name)
		}
		paths[i] = filepath.Join(directory, name)
	}
	return paths[0], paths[1], nil
}

func cacheOne(ctx context.Context, root *os.Root, name, pin, source string, fetch func(context.Context, string) (io.ReadCloser, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		f, _, err := fileguard.LocalFile(root, name, maxCatalog, true)
		if err != nil {
			return err
		}
		defer f.Close()
		return verifyCatalogBytes(ctx, f, io.Discard, pin, maxCatalog)
	}
	in, err := fetch(ctx, source)
	if err != nil {
		return err
	}
	defer in.Close()
	// One writer per pinned catalog. Never replace an existing publication.
	tmp := name + ".part"
	out, err := root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	err = verifyCatalogBytes(ctx, in, out, pin, maxCatalog)
	if err == nil {
		err = out.Sync()
	}
	if err = errors.Join(err, out.Close(), ctx.Err()); err != nil {
		return err
	}
	return root.Link(tmp, name)
}

func verifyCatalogBytes(ctx context.Context, in io.Reader, out io.Writer, pin string, maxBytes int64) error {
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, hash), io.LimitReader(in, maxBytes+1))
	if err != nil || n == 0 || n > maxBytes || ctx.Err() != nil || fmt.Sprintf("%x", hash.Sum(nil)) != pin {
		return mismatch
	}
	return nil
}
