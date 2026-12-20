// Command krino-recovery-stage validates an existing signed PostgreSQL
// recovery set on offline media and again after a bounded private copy.
// This operator tool has no database endpoint, SQL or archive extraction.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/platform"
)

var (
	invalid    = errors.New("expected private, disjoint input, records key directory and destination with approved, bounded files")
	mismatch   = errors.New("recovery set failed signature, register pin, tenant or content checks")
	incomplete = errors.New("copy incomplete or changed, quarantine the reserved directory")
)

type options struct {
	media, out, key, tenant, pin string
	mib                          int64
}

func main() {
	var o options
	flag.StringVar(&o.media, "input", "", "absolute path to owner-private recovery media directory")
	flag.StringVar(&o.out, "destination", "", "absolute path to separate owner-private staging root")
	flag.StringVar(&o.key, "key", "", "absolute path to independently trusted records public key")
	flag.StringVar(&o.tenant, "tenant", "", "expected tenant of the audit checkpoint")
	flag.StringVar(&o.pin, "approved-sha256", "", "exact recovery manifest digest from the independent register")
	flag.Int64Var(&o.mib, "max-mib", 1024, "total input ceiling in MiB (1-8192)")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	err := o.run(ctx)
	cancel()
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Recovery staging failed.", err)
		os.Exit(1)
	}
	fmt.Printf("Verified and staged %s/set for isolated review. No database opened.\n", o.pin)
}

func privateRoot(path string) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, invalid
	}
	canonical, e := filepath.EvalSymlinks(path)
	if e != nil || canonical != path {
		return nil, invalid
	}
	return fileguard.LocalRoot(path, true)
}

func disjoint(a, b string) bool {
	return !strings.HasPrefix(a+"/", b+"/") && !strings.HasPrefix(b+"/", a+"/")
}

func (o options) verify(ctx context.Context, path string) error {
	file := func(name string) string { return filepath.Join(path, name) }
	set := platform.RecoverySet{Tenant: o.tenant, Dump: file("database.dump"), Audit: file("audit.log"), Checkpoint: file("checkpoint.json")}
	if set.Verify(ctx, file("manifest.json"), file("manifest.sig"), o.key, o.pin) != nil {
		return mismatch
	}
	return ctx.Err()
}

type entry struct {
	name    string
	maximum int64
	input   *os.File
	size    int64
}

func capacity(out string, bytes int64) bool {
	var st syscall.Statfs_t
	if syscall.Statfs(out, &st) != nil || st.Bsize <= 0 {
		return false
	}
	// Leave 16 MiB for directory metadata and filesystem rounding.
	blocks := (bytes + (16 << 20)) / int64(st.Bsize)
	return blocks >= 0 && st.Bavail > uint64(blocks)
}

func (o options) run(ctx context.Context) error {
	keyDir := filepath.Dir(o.key)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(o.pin) || !regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`).MatchString(o.tenant) ||
		o.mib < 1 || o.mib > 8192 || filepath.Clean(o.key) != o.key || !disjoint(o.media, o.out) || !disjoint(o.media, keyDir) || !disjoint(o.out, keyDir) {
		return invalid
	}
	source, e := privateRoot(o.media)
	if e != nil {
		return invalid
	}
	defer source.Close()
	dest, e := privateRoot(o.out)
	if e != nil {
		return invalid
	}
	defer dest.Close()
	keys, e := privateRoot(keyDir)
	if e != nil {
		return invalid
	}
	defer keys.Close()
	if key, _, e := fileguard.LocalFile(keys, filepath.Base(o.key), 4096, true); e != nil || key.Close() != nil {
		return invalid
	}
	if _, err := dest.Lstat(o.pin); !os.IsNotExist(err) {
		return errors.New("recovery point already reserved or destination unavailable")
	}
	limit := o.mib << 20
	entries := []entry{{name: "manifest.json", maximum: 4096}, {name: "manifest.sig", maximum: 64},
		{name: "checkpoint.json", maximum: 2048}, {name: "audit.log", maximum: 1 << 30}, {name: "database.dump", maximum: limit}}
	var total int64
	for i := range entries {
		r := &entries[i]
		r.input, r.size, e = fileguard.LocalFile(source, r.name, min(r.maximum, limit-total), true)
		if e != nil {
			return invalid
		}
		defer r.input.Close()
		total += r.size
	}
	if !capacity(o.out, total) {
		return errors.New("insufficient private storage for recovery and reserve")
	}
	if err := o.verify(ctx, o.media); err != nil {
		return err
	}

	// Exclusive reservation prevents concurrent copies or replacing any prior
	// set. Never present a partially copied directory under the final name.
	if dest.Mkdir(o.pin, 0700) != nil {
		return invalid
	}
	work, e := fileguard.Child(dest, o.pin)
	if e != nil {
		return incomplete
	}
	defer work.Close()
	if work.Mkdir("partial", 0700) != nil {
		return incomplete
	}
	scratch, e := fileguard.Child(work, "partial")
	if e != nil {
		return incomplete
	}
	defer scratch.Close()
	buf := make([]byte, 128<<10)
	for _, r := range entries {
		if err := r.copy(ctx, scratch, buf); err != nil {
			return incomplete
		}
	}
	if !syncRoot(scratch) {
		return incomplete
	}
	if err := o.verify(ctx, filepath.Join(o.out, o.pin, "partial")); err != nil {
		return incomplete
	}
	if ctx.Err() != nil || work.Rename("partial", "set") != nil || !syncRoot(work) || !syncRoot(dest) {
		return incomplete
	}
	return nil
}

func syncRoot(root *os.Root) bool {
	d, e := root.Open(".")
	return e == nil && errors.Join(d.Sync(), d.Close()) == nil
}

func (r entry) copy(ctx context.Context, dest *os.Root, buf []byte) (err error) {
	out, e := dest.OpenFile(r.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	for left := r.size; left > 0; {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		part := buf[:min(int64(len(buf)), left)]
		if _, e = io.ReadFull(r.input, part); e != nil {
			return e
		}
		if _, e = out.Write(part); e != nil {
			return e
		}
		left -= int64(len(part))
	}
	if n, e := r.input.Read(buf[:1]); e != io.EOF || n != 0 {
		return incomplete
	}
	return out.Sync()
}
