// Package supply runs the optional, pinned, offline file inventory provider.
package supply

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/child"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
)

const SyftSHA256 = "17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5"
const config = `check-for-app-update: false
parallelism: 1
package:
  nested-archive-max-depth: 1
  nested-archive-max-memory-bytes: 16777216
  nested-archive-max-disk-bytes: 0
`

var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,155}[.]whl$`)
var invalid = errors.New("unsupported or ambiguous artifact, expected a bounded Python wheel or package-lock.json")

func validate(name string, b []byte) error {
	if len(b) == 0 || len(b) > 8<<20 {
		return invalid
	}
	if name == "package-lock.json" {
		if !jsontext.Value(b).IsValid() || jsontext.Value(b).Kind() != '{' {
			return invalid
		}
		return nil
	}
	if !safeName.MatchString(name) {
		return invalid
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) == 0 || len(z.File) > 2000 {
		return invalid
	}
	seen := map[string]bool{}
	remaining := int64(16 << 20)
	for _, f := range z.File {
		key := strings.TrimSuffix(f.Name, "/")
		if !filepath.IsLocal(key) || filepath.Clean(key) != key || strings.Contains(key, "\\") || seen[key] || f.Flags&1 != 0 || !f.Mode().IsRegular() && !f.Mode().IsDir() {
			return invalid
		}
		seen[key] = true
		r, err := f.Open()
		if err != nil {
			return invalid
		}
		n, err := io.Copy(io.Discard, io.LimitReader(r, remaining+1))
		if closeErr := r.Close(); err != nil || closeErr != nil || n > remaining {
			return invalid
		}
		remaining -= n
	}
	return nil
}

// Generate snapshots the bytes once. Syft conversion uses that one inventory.
// Run with a dedicated unprivileged identity and no network or runtime socket.
func Generate(ctx context.Context, tool, artifact, app string) ([]byte, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || !filepath.IsAbs(tool) {
		return nil, errors.New("requires the pinned Linux amd64 Syft executable at an absolute path")
	}
	binary, err := child.Resolve(tool)
	if err != nil {
		return nil, err
	}
	f, err := fileguard.Open(binary, 128<<20, false)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, err = io.Copy(h, io.LimitReader(f, 128<<20))
	if closeErr := f.Close(); err != nil || closeErr != nil || fmt.Sprintf("%x", h.Sum(nil)) != SyftSHA256 {
		return nil, errors.New("Syft 1.57.2 executable pin mismatch")
	}
	b, err := fileguard.Read(artifact, 8<<20, false)
	name := filepath.Base(artifact)
	if err != nil || validate(name, b) != nil {
		return nil, invalid
	}
	dir, err := os.MkdirTemp("", "krino-inventory-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	subject := filepath.Join(dir, name)
	settings := filepath.Join(dir, "syft.yaml")
	native := filepath.Join(dir, "inventory.json")
	if err = os.WriteFile(subject, b, 0600); err != nil {
		return nil, err
	}
	if err = os.WriteFile(settings, []byte(config), 0600); err != nil {
		return nil, err
	}
	env := []string{"HOME=" + dir, "TMPDIR=" + dir, "PATH=/nonexistent", "SYFT_CHECK_FOR_APP_UPDATE=false", "GOPROXY=off", "GOMAXPROCS=2"}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	docs := map[string][]byte{}
	for _, format := range []string{"syft", "cyclonedx", "spdx"} {
		action, input := "convert", native
		if format == "syft" {
			action, input = "scan", "file:"+subject
		}
		data, err := child.Capture(ctx, binary, []string{action, input, "-c", settings, "-q", "-o", format + "-json"}, env)
		if err != nil {
			return nil, fmt.Errorf("Syft %s failed: %w", format, err)
		}
		docs[format] = data
		if format == "syft" {
			if err = os.WriteFile(native, data, 0600); err != nil {
				return nil, err
			}
		}
	}
	return report.FileSet(fmt.Sprintf("sha256:%x", sha256.Sum256(b)), app, time.Now().UTC(), docs)
}
