package collect

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"

	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/asset"
)

type section struct{ offset, size int64 }
type spool struct {
	ctx      context.Context
	file     io.ReaderAt
	sections map[string]section
	policy   ocilimits.Policy
}
type interruptible struct {
	ctx context.Context
	io.Reader
}

func (r interruptible) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(b)
}
func zeroTail(r io.Reader) bool {
	var b [32768]byte
	for {
		n, e := r.Read(b[:])
		if len(bytes.Trim(b[:n], "\x00")) > 0 {
			return false
		}
		if e != nil {
			return e == io.EOF
		}
	}
}

// OfflineFile reads a private, immutable worker spool. Check the whole archive
// before interpreting any files. Only descriptors, metadata and selected
// package records need to be retained in memory between passes.
func OfflineFile(ctx context.Context, file io.ReaderAt, size int64, expected, platform string, p ocilimits.Policy) (*asset.Asset, string, error) {
	if !p.Valid() || !offlineScope(platform, 1) || size < 1024 || size > p.Archive() || size%512 != 0 {
		return nil, "", errLayout
	}
	d := &spool{ctx, file, map[string]section{}, p}
	files := map[string][]byte{}
	src := &io.LimitedReader{R: interruptible{ctx, io.NewSectionReader(file, 0, size)}, N: size}
	tr := tar.NewReader(src)
	for {
		before := src.N
		h, e := tr.Next()
		if e == io.EOF {
			if before-src.N < 1024 || !zeroTail(src) || src.N != 0 {
				return nil, "", errLayout
			}
			break
		}
		if e != nil || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Linkname != "" || h.Size <= 0 || h.Size > src.N-1024 || len(files) >= 5+p.Count() {
			return nil, "", errLayout
		}
		if _, ok := files[h.Name]; ok {
			return nil, "", errLayout
		}
		switch h.Name {
		case "index.json", "manifest.json", "oci-layout":
			if h.Size > metadataLimit {
				return nil, "", errLayout
			}
			files[h.Name], e = io.ReadAll(tr)
			if e != nil {
				return nil, "", errLayout
			}
		default:
			start := size - src.N
			digest := sha256.New()
			n, e := io.CopyN(digest, tr, h.Size)
			if e != nil || n != h.Size || fmt.Sprintf("blobs/sha256/%x", digest.Sum(nil)) != h.Name {
				return nil, "", errLayout
			}
			d.sections[h.Name] = section{start, n}
			files[h.Name] = nil
		}
	}
	return verifyLayout(files, expected, platform, p.Expanded(), false, nil, d)
}

func (d *spool) reader(b blobRef) io.Reader {
	id, ok := strings.CutPrefix(b.Digest, "sha256:")
	if !ok || len(id) != 64 {
		return nil
	}
	s := d.sections["blobs/sha256/"+id]
	if s.size == 0 || s.size != int64(b.Size) {
		return nil
	}
	return interruptible{d.ctx, io.NewSectionReader(d.file, s.offset, s.size)}
}
func (d *spool) metadata(b blobRef) []byte {
	r := d.reader(b)
	if r == nil || b.Size > metadataLimit {
		return nil
	}
	raw, e := io.ReadAll(r)
	if e != nil {
		return nil
	}
	return raw
}

type decodedLayer struct {
	io.ReadCloser
	compressed *bufio.Reader
}

func (d *spool) open(b blobRef) (decodedLayer, error) {
	raw := d.reader(b)
	if raw == nil {
		return decodedLayer{}, errLayout
	}
	if b.Media == ocilimits.OCI+"layer.v1.tar" {
		return decodedLayer{ReadCloser: io.NopCloser(raw)}, nil
	}
	src := bufio.NewReader(raw)
	z, e := gzip.NewReader(src)
	if e != nil {
		return decodedLayer{}, errLayout
	}
	z.Multistream(false)
	return decodedLayer{z, src}, nil
}

type extractionBudget struct {
	entries  int
	retained int64
}

func (d *spool) checkLayer(ref blobRef, expected string, left *int64, budget *extractionBudget) bool {
	layer, e := d.open(ref)
	if e != nil {
		return false
	}
	sum := sha256.New()
	r := &io.LimitedReader{R: io.TeeReader(layer, sum), N: *left + 1}
	ok := checkTarLayer(r, budget)
	if layer.Close() != nil || !ok || r.N <= 0 || fmt.Sprintf("sha256:%x", sum.Sum(nil)) != expected {
		return false
	}
	if layer.compressed != nil {
		if _, e := layer.compressed.ReadByte(); e != io.EOF {
			return false
		}
	}
	*left = r.N - 1
	return true
}
