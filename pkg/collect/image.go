package collect

import (
	"archive/tar"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/radmike78/scanner/pkg/asset"
)

// Options configure an image scan.
type Options struct {
	// Keychain resolves registry credentials. Nil means anonymous, which is
	// fine for public images and useless for everything else — see pkg/registry.
	Keychain authn.Keychain
	// CACert is a PEM bundle for registries with an internal certificate
	// authority, which is the right answer for a self-signed registry.
	CACert string
	// SkipTLSVerify disables certificate verification. It exists because
	// internal registries with expired or mismatched certificates exist, but a
	// scan that used it records the fact as a gap: results fetched over an
	// unverified connection are not evidence of the same quality.
	SkipTLSVerify bool
	// Platform picks one image out of a multi-architecture index. Defaults to
	// linux/amd64 — guessing from the host would make a scan's results depend
	// on where it ran, which is not a property anyone wants.
	Platform string
	// Insecure allows plain HTTP, for local registries in test setups.
	Insecure bool
	// MaxLayerBytes bounds how much of a single layer will be read, so a
	// hostile or broken image cannot exhaust the scanner. Zero means 2 GiB.
	MaxLayerBytes int64
}

// DefaultMaxLayerBytes is generous for real images and still bounded.
const DefaultMaxLayerBytes = 2 << 30

// Image pulls an image and returns it as an asset with its inventory.
func Image(ctx context.Context, ref string, opt Options) (*asset.Asset, error) {
	if opt.MaxLayerBytes == 0 {
		opt.MaxLayerBytes = DefaultMaxLayerBytes
	}
	platform := opt.Platform
	if platform == "" {
		platform = "linux/amd64"
	}
	plat, err := v1.ParsePlatform(platform)
	if err != nil {
		return nil, fmt.Errorf("platform %q: %w", platform, err)
	}

	var nameOpts []name.Option
	if opt.Insecure {
		nameOpts = append(nameOpts, name.Insecure)
	}
	parsed, err := name.ParseReference(ref, nameOpts...)
	if err != nil {
		return nil, fmt.Errorf("reference %q: %w", ref, err)
	}

	keychain := opt.Keychain
	if keychain == nil {
		keychain = authn.DefaultKeychain
	}
	rt, err := transport(opt)
	if err != nil {
		return nil, err
	}

	img, err := remote.Image(parsed,
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(keychain),
		remote.WithPlatform(*plat),
		remote.WithTransport(rt),
	)
	if err != nil {
		return nil, fmt.Errorf("pull %s: %w", ref, describeAuthError(err))
	}

	digest, err := img.Digest()
	if err != nil {
		return nil, err
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}

	a := &asset.Asset{
		ID:   asset.NewID(asset.KindContainerImage, digest.String()),
		Kind: asset.KindContainerImage,
		Name: ref,
		Source: asset.Source{
			Collector: asset.CollectorRegistry,
			Reference: ref,
			Digest:    digest.String(),
		},
		Platform: asset.Platform{
			OS:           cfg.OS,
			Architecture: cfg.Architecture,
		},
		User:        cfg.Config.User,
		CollectedAt: time.Now().UTC(),
		Config:      imageConfig(cfg),
		Labels:      cfg.Config.Labels,
	}

	// Record the index the platform image came from, if the tag names one.
	// A failure here costs only that cross-reference, never the scan.
	if desc, err := remote.Get(parsed, remote.WithContext(ctx), remote.WithAuthFromKeychain(keychain), remote.WithTransport(rt)); err == nil && desc.MediaType.IsIndex() {
		a.Source.IndexDigest = desc.Digest.String()
	}

	if opt.SkipTLSVerify {
		a.Partial = true
		a.Gaps = append(a.Gaps, "this image was pulled with certificate verification disabled: "+
			"the registry's identity was not established, so treat this inventory as unverified")
	}

	v, err := walk(layers, opt.MaxLayerBytes)
	if err != nil {
		return nil, err
	}
	if err := inventory(a, v.files); err != nil {
		return nil, err
	}
	a.Facts = v.facts()
	goPkgs, bins := v.goInventory()
	a.Packages = append(a.Packages, goPkgs...)
	a.Binaries = bins
	for _, b := range bins {
		if b.FunctionCount == 0 {
			a.Gaps = append(a.Gaps, "the function table of "+b.Path+" could not be read: whether it contains a vulnerable function cannot be checked, so its Go findings stay unconfirmed")
		}
	}
	if len(a.Packages) == 0 {
		a.Partial = true
		a.Gaps = append(a.Gaps, "no package database was found in this image: it may be a scratch or distroless image, "+
			"or built by a package manager this collector does not read yet (rpm is not implemented)")
	}
	return a, nil
}

// imageConfig keeps the parts of the image configuration that bear on how it
// can be attacked. Environment variables are deliberately not copied: they are
// where images carry credentials, and a scan report is not a place to put them.
func imageConfig(cfg *v1.ConfigFile) *asset.ImageConfig {
	c := &asset.ImageConfig{
		Entrypoint: cfg.Config.Entrypoint,
		Cmd:        cfg.Config.Cmd,
		WorkingDir: cfg.Config.WorkingDir,
	}
	for p := range cfg.Config.ExposedPorts {
		c.ExposedPorts = append(c.ExposedPorts, p)
	}
	sort.Strings(c.ExposedPorts)
	return c
}

// transport builds the HTTP transport, honouring an internal certificate
// authority where one is configured.
func transport(opt Options) (http.RoundTripper, error) {
	base := remote.DefaultTransport.(*http.Transport).Clone()
	if opt.CACert == "" && !opt.SkipTLSVerify {
		return base, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opt.CACert != "" {
		pem, err := os.ReadFile(opt.CACert)
		if err != nil {
			return nil, fmt.Errorf("ca certificate: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca certificate %s contains no usable certificates", opt.CACert)
		}
		tlsCfg.RootCAs = pool
	}
	if opt.SkipTLSVerify {
		tlsCfg.InsecureSkipVerify = true
	}
	base.TLSClientConfig = tlsCfg
	return base, nil
}

// describeAuthError turns a bare 401 or 403 into something a person can act
// on, because "UNAUTHORIZED" with no further detail is the single most common
// way a scanner wastes somebody's afternoon.
func describeAuthError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNAUTHORIZED"), strings.Contains(msg, "401"):
		return fmt.Errorf("%w\n  the registry rejected the credentials this scan offered — check which source was used above, "+
			"or pass --pull-secret, --auth-file, or --username and --password", err)
	case strings.Contains(msg, "DENIED"), strings.Contains(msg, "403"):
		return fmt.Errorf("%w\n  the credentials were accepted but do not grant pull access to this repository", err)
	case strings.Contains(msg, "certificate"):
		return fmt.Errorf("%w\n  the registry's certificate could not be verified — pass --ca-cert with your internal CA bundle", err)
	}
	return err
}

// interesting decides which paths are worth keeping while walking layers.
// Reading every file of every layer into memory would not survive a real
// image; this keeps the walk streaming and the memory bounded.
func interesting(p string) bool {
	switch p {
	case "var/lib/dpkg/status", "lib/apk/db/installed", "etc/os-release", "usr/lib/os-release":
		return true
	}
	switch {
	case strings.HasSuffix(p, "/package-lock.json"), p == "package-lock.json":
		return true
	case strings.HasSuffix(p, ".dist-info/METADATA"), strings.HasSuffix(p, ".egg-info/PKG-INFO"):
		return true
	case rpmDB(p):
		// Recorded so the gap can be reported honestly rather than silently
		// producing an empty inventory for a Red Hat image.
		return true
	}
	return false
}

// flatten builds the image's final view of the files worth reading. Layers are
// applied in order; a later layer replaces an earlier file, and a whiteout
// marker removes it, exactly as the runtime would see it.
func flatten(layers []v1.Layer, maxBytes int64) (map[string][]byte, error) {
	v, err := walk(layers, maxBytes)
	if err != nil {
		return nil, err
	}
	return v.files, nil
}

// walk is flatten plus what the walk notices on the way past: tools in bin
// directories, setuid files, file capabilities, and Go programs.
func walk(layers []v1.Layer, maxBytes int64) (*view, error) {
	v := newView()

	for _, layer := range layers {
		rc, err := layer.Uncompressed()
		if err != nil {
			return nil, err
		}
		err = func() error {
			defer rc.Close()
			tr := tar.NewReader(io.LimitReader(rc, maxBytes))
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
				clean := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
				base := path.Base(clean)

				// Whiteouts: .wh..wh..opq clears a directory, .wh.<name>
				// deletes one entry.
				if base == ".wh..wh..opq" {
					v.clear(path.Dir(clean))
					continue
				}
				if strings.HasPrefix(base, ".wh.") {
					v.remove(path.Join(path.Dir(clean), strings.TrimPrefix(base, ".wh.")))
					continue
				}
				// Any new entry at a path replaces whatever a lower layer had
				// there, whatever kind of entry either one is.
				v.remove(clean)

				if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
					if kind := toolKind(clean); kind != "" {
						v.tools[clean] = kind
					}
				}
				if hdr.Typeflag != tar.TypeReg {
					continue
				}
				if hdr.Mode&0o6000 != 0 && hdr.Mode&0o111 != 0 {
					v.setuid[clean] = true
				}
				if _, ok := hdr.PAXRecords["SCHILY.xattr.security.capability"]; ok {
					v.caps[clean] = true
				}
				if interesting(clean) {
					buf, err := io.ReadAll(io.LimitReader(tr, maxBytes))
					if err != nil {
						return err
					}
					v.files[clean] = buf
					continue
				}
				if hdr.Mode&0o111 != 0 {
					gb, ok, err := maybeGoBinary(tr, hdr.Size)
					if err != nil {
						return err
					}
					if ok {
						v.binaries[clean] = gb
					}
				}
			}
		}()
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}

// inventory runs each parser over the files that were found.
func inventory(a *asset.Asset, files map[string][]byte) error {
	if b, ok := files["etc/os-release"]; ok {
		a.Platform.Distro, a.Platform.DistroVersion = osRelease(string(b))
	} else if b, ok := files["usr/lib/os-release"]; ok {
		a.Platform.Distro, a.Platform.DistroVersion = osRelease(string(b))
	}

	if b, ok := files["var/lib/dpkg/status"]; ok {
		pkgs, err := dpkgStatus(strings.NewReader(string(b)))
		if err != nil {
			return fmt.Errorf("dpkg status: %w", err)
		}
		a.Packages = append(a.Packages, located(pkgs, "var/lib/dpkg/status")...)
	}
	if b, ok := files["lib/apk/db/installed"]; ok {
		pkgs, err := apkInstalled(strings.NewReader(string(b)))
		if err != nil {
			return fmt.Errorf("apk database: %w", err)
		}
		a.Packages = append(a.Packages, located(pkgs, "lib/apk/db/installed")...)
	}

	for p, b := range files {
		switch {
		case strings.HasSuffix(p, "package-lock.json"):
			pkgs, err := nodeLockfile(strings.NewReader(string(b)), p)
			if err != nil {
				// A malformed lockfile is a gap in this image's inventory, not
				// a reason to fail the whole scan and report nothing.
				a.Partial = true
				a.Gaps = append(a.Gaps, fmt.Sprintf("could not read %s: %v", p, err))
				continue
			}
			a.Packages = append(a.Packages, pkgs...)
		case strings.HasSuffix(p, ".dist-info/METADATA"), strings.HasSuffix(p, ".egg-info/PKG-INFO"):
			pkgs, err := pythonMetadata(strings.NewReader(string(b)), p)
			if err != nil {
				a.Partial = true
				a.Gaps = append(a.Gaps, fmt.Sprintf("could not read %s: %v", p, err))
				continue
			}
			a.Packages = append(a.Packages, pkgs...)
		}
	}

	rpm := false
	for p := range files {
		if rpmDB(p) {
			rpm = true
			a.Partial = true
			a.Gaps = append(a.Gaps, "this image uses an rpm database, which this collector cannot read yet: "+
				"its OS packages are missing from the inventory, and that is a gap rather than a clean result")
			break
		}
	}

	// Backstop: an image that names its distribution but yielded no OS
	// packages was not fully read, whatever the reason. Without this, a
	// package database in a place this collector does not know reads as an
	// image with nothing installed.
	if !rpm && a.Platform.Distro != "" {
		osPkgs := 0
		for _, pk := range a.Packages {
			if pk.Type == "deb" || pk.Type == "apk" || pk.Type == "rpm" {
				osPkgs++
			}
		}
		if osPkgs == 0 {
			a.Partial = true
			a.Gaps = append(a.Gaps, fmt.Sprintf("the image identifies itself as %s %s, but no package database this collector reads was found: "+
				"its OS packages are missing from the inventory, and that is a gap rather than a clean result",
				a.Platform.Distro, a.Platform.DistroVersion))
		}
	}
	return nil
}

// rpmDB reports whether a path is part of an rpm database. Older systems
// keep it in /var/lib/rpm; SUSE, Fedora 36+ and RHEL 10 moved it to
// /usr/lib/sysimage/rpm, and missing that move reported SUSE-based images,
// such as Rancher's, as fully scanned.
func rpmDB(p string) bool {
	return strings.HasPrefix(p, "var/lib/rpm/") || strings.HasPrefix(p, "usr/lib/sysimage/rpm/")
}

func located(pkgs []asset.Package, at string) []asset.Package {
	for i := range pkgs {
		pkgs[i].Locations = append(pkgs[i].Locations, at)
	}
	return pkgs
}

// osRelease reads ID and VERSION_ID, which is how a distro identifies itself
// and therefore which advisory feed applies.
func osRelease(s string) (string, string) {
	var id, version string
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	return id, version
}
