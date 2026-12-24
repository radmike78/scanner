package collect

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/contentscan"
	"github.com/radmike78/scanner/pkg/mcpconfig"
	"github.com/radmike78/scanner/pkg/modelfile"
	"github.com/radmike78/scanner/pkg/rpmdb"
)

// Options configure an image scan.
type Options struct {
	// Keychain resolves registry credentials. Nil means anonymous, which is
	// fine for public images and useless for everything else — see pkg/registry.
	Keychain authn.Keychain
	// CACert is a PEM bundle for registries with an internal certificate
	// authority, which is the right answer for a self-signed registry.
	CACert string
	// SkipTLSVerify is retained for compatibility. Such requests are rejected.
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

// DefaultMaxLayerBytes bounds how much of one layer is streamed. Images that
// carry AI frameworks and model weights have layers of tens of gigabytes; at
// the earlier bound of 2 GiB such an image could not be scanned at all. A
// layer is streamed, not stored, so this bounds time. What is kept in memory
// is bounded separately, by maxKeptBytes and the limits on each kind of file.
const DefaultMaxLayerBytes = 64 << 30

// maxKeptBytes is the largest single file the walk holds in memory to parse:
// a package database, a lock file. Real ones are far smaller.
const maxKeptBytes = 1 << 30

// maxModelFiles bounds how many model files are recorded for one image.
const maxModelFiles = 2000

// ArchivePrefix marks a reference to an image saved to a file, as written by
// "podman save" or "docker save", instead of one in a registry.
const ArchivePrefix = "docker-archive:"

// ArchivePath returns the file a reference names, when it names one.
func ArchivePath(ref string) (string, bool) {
	if !strings.HasPrefix(ref, ArchivePrefix) {
		return "", false
	}
	return strings.TrimPrefix(ref, ArchivePrefix), true
}

// archiveImage reads an image from a file on this machine. It is how an
// image that was just built, and is in no registry yet, gets scanned before
// anyone decides to publish it. The file must hold exactly one image.
func archiveImage(ref, path string, maxBytes int64) (*asset.Asset, error) {
	if path == "" {
		return nil, fmt.Errorf("reference %q names no file", ref)
	}
	img, err := tarball.ImageFromPath(path, nil)
	if err != nil {
		return nil, fmt.Errorf("read image archive %s: %w (save one image per file, for example: podman save -o FILE IMAGE)", path, err)
	}
	// A saved image is named by its image ID: the digest of its
	// configuration, which is what "podman images" shows for it. It has no
	// registry digest of its own. One can be worked out, by compressing
	// every layer as a registry would hold it, but that took as long as
	// the rest of the scan and gave a number no other tool agrees on.
	digest, err := img.ConfigName()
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
			Collector: asset.CollectorLocalStore,
			Reference: ref,
			Digest:    digest.String(),
		},
		Platform:    asset.Platform{OS: cfg.OS, Architecture: cfg.Architecture},
		User:        cfg.Config.User,
		CollectedAt: time.Now().UTC(),
		Config:      imageConfig(cfg),
		Labels:      cfg.Config.Labels,
	}
	return inventoryLayers(a, layers, maxBytes)
}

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

	if path, ok := ArchivePath(ref); ok {
		return archiveImage(ref, path, opt.MaxLayerBytes)
	}

	var nameOpts []name.Option
	if opt.Insecure {
		nameOpts = append(nameOpts, name.Insecure)
	}
	parsed, err := name.ParseReference(ref, nameOpts...)
	if err != nil {
		return nil, fmt.Errorf("reference %q: %w", ref, err)
	}

	// Do not send ambient or explicit credentials across an unverified
	// connection, including implicit HTTP chosen by the registry library.
	unverified := opt.SkipTLSVerify || parsed.Context().Registry.Scheme() != "https"
	auth := remote.WithAuth(authn.Anonymous)
	if !unverified && opt.Keychain != nil {
		auth = remote.WithAuthFromKeychain(opt.Keychain)
	}
	rt, err := transport(opt)
	if err != nil {
		return nil, err
	}

	img, err := remote.Image(parsed,
		remote.WithContext(ctx),
		auth,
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
	if desc, err := remote.Get(parsed, remote.WithContext(ctx), auth, remote.WithTransport(rt)); err == nil && desc.MediaType.IsIndex() {
		a.Source.IndexDigest = desc.Digest.String()
	}

	if unverified {
		a.Partial = true
		a.Gaps = append(a.Gaps, "this image was pulled without verified TLS: "+
			"the registry's identity was not established, so treat this inventory as unverified")
	}

	return inventoryLayers(a, layers, opt.MaxLayerBytes)
}

func inventoryLayers(a *asset.Asset, layers []v1.Layer, maxBytes int64) (*asset.Asset, error) {
	v, err := walk(layers, maxBytes)
	if err != nil {
		return nil, err
	}
	return inventoryView(a, v)
}
func inventoryView(a *asset.Asset, v *view) (*asset.Asset, error) {
	for cs := range v.contentSets {
		a.Platform.ContentSets = append(a.Platform.ContentSets, cs)
	}
	sort.Strings(a.Platform.ContentSets)
	owners, err := inventoryOwners(a, v.files)
	if err != nil {
		return nil, err
	}
	a.Facts = v.facts()
	if a.Config != nil {
		a.Facts.Secrets = append(a.Config.Secrets, a.Facts.Secrets...)
		a.Config.Secrets = nil
	}
	goPkgs, bins := v.goInventory()
	a.Packages = append(a.Packages, goPkgs...)
	javaInventory(a, v.files, owners)
	runtimeInventory(a, v.files, owners)
	modelInventory(a, v.files)
	markManaged(a, owners)
	a.Binaries = bins
	for _, b := range bins {
		if b.FunctionCount == 0 {
			a.Gaps = append(a.Gaps, "the function table of "+b.Path+" could not be read: whether it contains a vulnerable function cannot be checked, so its Go findings stay unconfirmed")
		}
	}
	if len(a.Packages) == 0 {
		a.Partial = true
		a.Gaps = append(a.Gaps, "no package database was found in this image: it may be a scratch or distroless image, "+
			"or built by a package manager this collector does not read yet")
	}
	return a, nil
}

// modelInventory lists the model files the walk recorded.
func modelInventory(a *asset.Asset, files map[string][]byte) {
	var paths, sigs []string
	for p := range files {
		switch ok, _ := modelfile.Candidate(p); {
		case ok && !javaArchive(p):
			paths = append(paths, p)
		case modelfile.SignatureCandidate(p):
			sigs = append(sigs, p)
		}
	}
	if len(paths) == 0 {
		return
	}
	sort.Strings(paths)
	sort.Strings(sigs)
	if a.Facts == nil {
		a.Facts = &asset.Facts{}
	}
	for _, p := range sigs {
		var s modelfile.Signature
		if json.Unmarshal(files[p], &s) == nil && s.Path == p && len(s.Resources) > 0 {
			a.Facts.ModelSignatures = append(a.Facts.ModelSignatures, s)
		}
	}
	for _, p := range paths {
		var f modelfile.File
		if json.Unmarshal(files[p], &f) == nil && f.Path == p {
			a.Facts.Models = append(a.Facts.Models, f)
		}
	}
	if len(paths) >= maxModelFiles {
		a.Gaps = append(a.Gaps, fmt.Sprintf("this image holds more than %d model files; only the first %d found were recorded", maxModelFiles, maxModelFiles))
	}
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
	c.Secrets = configSecrets(cfg)
	return c
}

// configSecrets looks for credentials in the two places an image keeps
// values that are not files: its environment, and the record of the
// commands that built it, where a build argument stays readable for good.
// Only where each was found is kept.
func configSecrets(cfg *v1.ConfigFile) []contentscan.Hit {
	var out []contentscan.Hit
	add := func(where, name, value string) {
		if len(out) < maxLeaks {
			out = append(out, contentscan.Value(where, name, value)...)
		}
	}
	// A value set with ENV is in the environment and in the history. It is
	// one thing, said once, where it takes effect.
	inEnv := map[string]bool{}
	for _, kv := range cfg.Config.Env {
		if name, value, ok := strings.Cut(kv, "="); ok {
			before := len(out)
			add("the image's environment", name, value)
			inEnv[name] = len(out) > before
		}
	}
	for _, h := range cfg.History {
		line := h.CreatedBy
		if len(line) > 16<<10 {
			line = line[:16<<10]
		}
		// A build records each step as text. Values given as NAME=value
		// are read by name; the whole line is read for anything with a
		// form of its own.
		named := false
		for _, word := range strings.Fields(line) {
			if name, value, ok := strings.Cut(strings.Trim(word, `"'`), "="); ok && name != "" {
				if inEnv[strings.TrimLeft(name, "-|")] {
					named = true
					continue
				}
				before := len(out)
				add("the image's build history", strings.TrimLeft(name, "-|"), strings.Trim(value, `"'`))
				named = named || len(out) > before
			}
		}
		if !named {
			add("the image's build history", "", line)
		}
	}
	return out
}

// transport builds the HTTP transport, honouring an internal certificate
// authority where one is configured.
func transport(opt Options) (http.RoundTripper, error) {
	base := remote.DefaultTransport.(*http.Transport).Clone()
	if opt.SkipTLSVerify {
		return nil, errors.New("registry TLS verification is required, configure the registry CA")
	}
	if opt.CACert == "" {
		return base, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opt.CACert != "" {
		pem, err := fileguard.Read(opt.CACert, 4<<20, false)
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
	case rpmDBFile(p):
		return true
	case strings.HasPrefix(p, "var/lib/dpkg/info/") && strings.HasSuffix(p, ".list"):
		// Which files each deb installed: how a Python library shipped as
		// python3-urllib3 is told apart from one installed with pip.
		return true
	}
	return false
}

// maxNodeManifest bounds one installed package's manifest. Real ones are a
// few kilobytes; an image can hold tens of thousands of them.
const maxNodeManifest = 1 << 20

// nodeModule reports whether a path is the manifest of an installed npm
// package: node_modules/NAME/package.json or node_modules/@SCOPE/NAME/package.json.
//
// A lockfile says what a project asked for. This is what is there: the
// packages npm itself is made of, a tool installed with npm install -g, an
// application copied into the image without its lockfile.
func nodeModule(p string) bool {
	_, ok := nodeModuleName(p)
	return ok
}

func nodeModuleName(p string) (string, bool) {
	dir, ok := strings.CutSuffix(p, "/package.json")
	if !ok {
		return "", false
	}
	i := strings.LastIndex(dir, "node_modules/")
	if i < 0 || i > 0 && dir[i-1] != '/' {
		return "", false
	}
	name := dir[i+len("node_modules/"):]
	scope, rest, scoped := strings.Cut(name, "/")
	switch {
	case name == "" || strings.HasPrefix(name, "."):
		return "", false
	case !scoped:
		return name, !strings.HasPrefix(name, "@")
	case strings.HasPrefix(scope, "@") && len(scope) > 1 && rest != "" && !strings.Contains(rest, "/"):
		return name, true
	}
	return "", false
}

// nodeManifest reads an installed npm package's name and version. The name
// has to be the one its folder has: a manifest that says otherwise is a
// fixture or a workspace link, not an installed package of that name.
func nodeManifest(b []byte, at string) (asset.Package, bool) {
	var m struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	want, _ := nodeModuleName(at)
	if json.Unmarshal(b, &m) != nil || m.Name != want || m.Version == "" || len(m.Version) > 128 || strings.ContainsAny(m.Version, " \t\r\n") {
		return asset.Package{}, false
	}
	p := asset.Package{
		Name: m.Name, Version: m.Version, Type: "npm", Origin: asset.OriginImage,
		PURL:      "pkg:npm/" + m.Name + "@" + m.Version,
		Locations: []string{at},
	}
	p.ID = p.Type + ":" + m.Name + ":" + m.Version
	return p, true
}

// mergeNode keeps one entry for each npm package and version, with every
// place it was found. A package is commonly both in a lockfile and
// installed, and installed more than once in nested folders.
func mergeNode(pkgs []asset.Package) []asset.Package {
	first := map[string]int{}
	out := pkgs[:0]
	for _, p := range pkgs {
		if p.Type != "npm" {
			out = append(out, p)
			continue
		}
		if i, ok := first[p.ID]; ok {
			for _, at := range p.Locations {
				if !slices.Contains(out[i].Locations, at) {
					out[i].Locations = append(out[i].Locations, at)
				}
			}
			continue
		}
		first[p.ID] = len(out)
		out = append(out, p)
	}
	return out
}

// rpmDirs are where rpm keeps its database, in order of preference: the
// current home (Fedora 36+, SUSE, RHEL 10), the traditional one, and
// rpm-ostree's (RHEL CoreOS, Fedora CoreOS).
var rpmDirs = []string{"usr/lib/sysimage/rpm/", "var/lib/rpm/", "usr/share/rpm/"}

// rpmDBFile reports whether a path is one of the files that hold rpm's
// package headers. The index files beside them (Name, Basenames,
// Providename ...) are derived data and can be large, so they are skipped.
func rpmDBFile(p string) bool {
	for _, d := range rpmDirs {
		if strings.HasPrefix(p, d) {
			switch strings.TrimPrefix(p, d) {
			case "Packages", "Packages.db", "rpmdb.sqlite", "rpmdb.sqlite-wal":
				return true
			}
		}
	}
	return false
}

// buildinfoFile reports whether a path records Red Hat content sets.
func buildinfoFile(p string) bool {
	return p == "root/buildinfo/content-sets.json" ||
		(strings.HasPrefix(p, "root/buildinfo/content_manifests/") && strings.HasSuffix(p, ".json"))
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
	return walkSource(len(layers), func(i int) (io.ReadCloser, error) { return layers[i].Uncompressed() }, maxBytes)
}
func walkSource(count int, open func(int) (io.ReadCloser, error), maxBytes int64) (*view, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("layer budget must be positive")
	}
	lower := newView()
	models := 0

	for i := range count {
		v := newView()
		hidden := map[string]bool{}
		rc, err := open(i)
		if err != nil {
			return nil, err
		}
		err = func() error {
			defer rc.Close()
			limited := &io.LimitedReader{R: rc, N: maxBytes}
			tr := tar.NewReader(limited)
			remaining := maxBytes
			names := int64(32 << 20)
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					// A limit at a block boundary looks like a valid EOF to
					// archive/tar. Account for padding and probe one byte past
					// the budget, including on a compressed input.
					if _, err := io.Copy(io.Discard, limited); err != nil {
						return err
					}
					if limited.N == 0 {
						n, err := io.CopyN(io.Discard, rc, 1)
						if n > 0 {
							return fmt.Errorf("layer exceeds decompressed byte budget")
						}
						if err != io.EOF {
							return fmt.Errorf("cannot verify end of layer: %w", err)
						}
					}
					return nil
				}
				if err != nil {
					return err
				}
				if hdr.Size < 0 || hdr.Size > remaining {
					return fmt.Errorf("layer exceeds logical content budget")
				}
				remaining -= hdr.Size
				names -= int64(len(hdr.Name))
				if names < 0 || len(hidden) >= 262144 || len(hdr.Name) > 4096 || strings.Count(hdr.Name, "/") > 128 {
					return fmt.Errorf("layer metadata budget exceeded")
				}
				// A backslash is an ordinary character in a Linux file name,
				// and systemd ships unit files that contain one
				// (system-systemd\x2dcryptsetup.slice), so refusing it
				// refused every image with systemd installed. Nothing is
				// written to disk here, so only names that climb out of the
				// image or are not relative are unsafe.
				if hdr.Name == "" || path.IsAbs(hdr.Name) || strings.Contains("/"+hdr.Name+"/", "/../") {
					return fmt.Errorf("unsafe layer entry path")
				}
				clean := path.Clean(hdr.Name)
				if clean == "." && hdr.Typeflag != tar.TypeDir {
					return fmt.Errorf("invalid layer root")
				}
				base := path.Base(clean)

				// Whiteouts: .wh..wh..opq clears a directory, .wh.<name>
				// deletes one entry.
				if base == ".wh..wh..opq" {
					hidden[path.Dir(clean)] = true
					continue
				}
				if strings.HasPrefix(base, ".wh.") {
					target := strings.TrimPrefix(base, ".wh.")
					if target == "" || target == "." || target == ".." {
						return fmt.Errorf("invalid layer whiteout")
					}
					hidden[path.Join(path.Dir(clean), target)] = true
					continue
				}
				// Any new entry at a path replaces whatever a lower layer had
				// there, whatever kind of entry either one is.
				lower.remove(clean)
				if hdr.Typeflag != tar.TypeDir {
					hidden[clean] = true
				}
				v.remove(clean)

				if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
					if kind := toolKind(clean); kind != "" {
						v.tools[clean] = kind
					}
				}
				if hdr.Typeflag != tar.TypeReg {
					continue
				}
				if h, ok := contentscan.Name(clean); ok {
					v.note(clean, []contentscan.Hit{h})
				}
				if hdr.Mode&0o6000 != 0 && hdr.Mode&0o111 != 0 {
					v.setuid[clean] = true
				}
				if _, ok := hdr.PAXRecords["SCHILY.xattr.security.capability"]; ok {
					v.caps[clean] = true
				}
				if buildinfoFile(clean) && hdr.Size < 1<<20 {
					buf, err := io.ReadAll(io.LimitReader(tr, 1<<20))
					if err != nil {
						return err
					}
					for _, cs := range contentSets(buf) {
						v.contentSets[cs] = true
					}
					continue
				}
				if ok, read := modelfile.Candidate(clean); ok {
					// A model file is recorded by name and size, and read
					// only when its format is one that can carry code.
					if models >= maxModelFiles {
						continue
					}
					models++
					var data []byte
					whole := false
					switch {
					case !read:
					case strings.HasSuffix(strings.ToLower(clean), ".npy"):
						// The header says whether it holds Python objects.
						if data, err = io.ReadAll(io.LimitReader(tr, 512)); err != nil {
							return err
						}
					case hdr.Size <= modelfile.MaxInspect:
						if data, err = io.ReadAll(io.LimitReader(tr, modelfile.MaxInspect)); err != nil {
							return err
						}
						whole = true
					}
					// Every model file is fingerprinted, whatever its size:
					// the stream is passing anyway, and the digest is what
					// lets a signature be checked and a model be pinned.
					sum := sha256.New()
					sum.Write(data)
					if rest := hdr.Size - int64(len(data)); !whole && rest > 0 {
						// The entry's size was checked against the
						// layer's budget above; read exactly that much.
						if _, err := io.CopyN(sum, tr, rest); err != nil {
							return err
						}
					}
					f := modelfile.Describe(clean, hdr.Size, data, whole)
					f.SHA256 = hex.EncodeToString(sum.Sum(nil))
					raw, err := json.Marshal(f)
					if err != nil {
						return err
					}
					v.files[clean] = raw
					continue
				}
				if modelfile.SignatureCandidate(clean) && !interesting(clean) {
					// Most files called something.sig are not model
					// signatures; one is kept only when it reads as one.
					if hdr.Size > 0 && hdr.Size <= modelfile.MaxSignature {
						buf, err := io.ReadAll(io.LimitReader(tr, modelfile.MaxSignature))
						if err != nil {
							return err
						}
						if sig, ok := modelfile.ReadSignature(clean, buf); ok {
							raw, err := json.Marshal(sig)
							if err != nil {
								return err
							}
							v.files[clean] = raw
						}
					}
					continue
				}
				if javaArchive(clean) {
					// Read, inventoried and dropped: only what it holds
					// is kept. One too large to read is said, not skipped.
					// What it holds is kept in place of the file, so a later
					// layer that deletes or replaces the archive removes
					// what was found in it too.
					if hdr.Size > maxJarBytes {
						v.files[clean] = jarFound{Problem: fmt.Sprintf("it is larger than %d MiB", maxJarBytes>>20)}.encode()
						continue
					}
					buf, err := io.ReadAll(io.LimitReader(tr, maxJarBytes))
					if err != nil {
						return err
					}
					v.files[clean] = readJar(buf, clean).encode()
					continue
				}
				if mcpconfig.Candidate(clean) && hdr.Size <= mcpconfig.MaxBytes && !interesting(clean) {
					// The settings that say which tools an AI model in
					// this image is given. Read for that, and for
					// credentials like any other settings file.
					buf, err := io.ReadAll(io.LimitReader(tr, mcpconfig.MaxBytes))
					if err != nil {
						return err
					}
					if servers := mcpconfig.Parse(clean, buf); len(servers) > 0 {
						v.mcp[clean] = servers
					}
					if contentscan.Wanted(clean, hdr.Size) {
						v.note(clean, contentscan.Scan(clean, buf))
					}
					continue
				}
				if interesting(clean) || nodeModule(clean) && hdr.Size <= maxNodeManifest || runtimeMarker(clean) && hdr.Size <= maxRuntimeMarker {
					if hdr.Size > maxKeptBytes {
						return fmt.Errorf("%s is larger than Krino will read into memory", clean)
					}
					buf, err := io.ReadAll(io.LimitReader(tr, min(maxBytes, maxKeptBytes)))
					if err != nil {
						return err
					}
					v.files[clean] = buf
					if contentscan.Wanted(clean, hdr.Size) {
						v.note(clean, contentscan.Scan(clean, buf))
					}
					continue
				}
				if contentscan.Wanted(clean, hdr.Size) {
					// Read for credentials and for signs of harm, and
					// dropped: only where each was found is kept.
					buf, err := io.ReadAll(io.LimitReader(tr, contentscan.MaxBytes))
					if err != nil {
						return err
					}
					v.note(clean, contentscan.Scan(clean, buf))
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
		lower.overlay(v, hidden)
	}
	return lower, nil
}

// inventory runs each parser over the files that were found.
func inventory(a *asset.Asset, files map[string][]byte) error {
	owners, err := inventoryOwners(a, files)
	markManaged(a, owners)
	return err
}

// inventoryOwners is inventory that also returns which OS package owns each
// file, so packages found later (Go programs) can be marked too.
func inventoryOwners(a *asset.Asset, files map[string][]byte) (ownersOut map[string]string, err error) {
	if b, ok := files["etc/os-release"]; ok {
		a.Platform.Distro, a.Platform.DistroVersion = osRelease(string(b))
	} else if b, ok := files["usr/lib/os-release"]; ok {
		a.Platform.Distro, a.Platform.DistroVersion = osRelease(string(b))
	}

	if b, ok := files["var/lib/dpkg/status"]; ok {
		pkgs, err := dpkgStatus(strings.NewReader(string(b)))
		if err != nil {
			return nil, fmt.Errorf("dpkg status: %w", err)
		}
		a.Packages = append(a.Packages, located(pkgs, "var/lib/dpkg/status")...)
	}
	if b, ok := files["lib/apk/db/installed"]; ok {
		pkgs, err := apkInstalled(strings.NewReader(string(b)))
		if err != nil {
			return nil, fmt.Errorf("apk database: %w", err)
		}
		a.Packages = append(a.Packages, located(pkgs, "lib/apk/db/installed")...)
	}

	// Scanner readers hash the package list, so ordering map keys inside
	// the JSON encoder alone cannot make repeat inventories comparable.
	paths := slices.Sorted(maps.Keys(files))
	for _, p := range paths {
		b := files[p]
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
		case nodeModule(p):
			// A manifest that cannot be read is not a gap: plenty of
			// packages ship broken ones as test data.
			if pkg, ok := nodeManifest(b, p); ok {
				a.Packages = append(a.Packages, pkg)
			}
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

	a.Packages = mergeNode(a.Packages)

	rpm, owners := readRPM(a, files)
	for _, p := range paths {
		b := files[p]
		if strings.HasPrefix(p, "var/lib/dpkg/info/") && strings.HasSuffix(p, ".list") {
			name, _, _ := strings.Cut(strings.TrimSuffix(path.Base(p), ".list"), ":")
			for _, line := range strings.Split(string(b), "\n") {
				if line = strings.TrimPrefix(strings.TrimSpace(line), "/"); line != "" && line != "." {
					owners[line] = "deb:" + name
				}
			}
		}
	}
	ownersOut = owners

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
	return ownersOut, nil
}

// readRPM reads the rpm database, if the image has one, and reports
// whether it found one. A database that cannot be read, wholly or in part,
// is a gap: the packages it holds are unknown, which is not the same as
// absent.
func readRPM(a *asset.Asset, files map[string][]byte) (bool, map[string]string) {
	owners := map[string]string{}
	// An image can hold more than one database: Oracle Linux 9's has a
	// near-empty one in /usr/lib/sysimage/rpm beside the real one in
	// /var/lib/rpm. Every one present is read and the fullest is used;
	// taking the first by location read an empty database as an image with
	// nothing installed.
	type result struct {
		at   string
		pkgs []rpmdb.Package
		err  error
	}
	var best *result
	for _, dir := range rpmDirs {
		db := map[string][]byte{}
		for p, b := range files {
			if strings.HasPrefix(p, dir) {
				db[strings.TrimPrefix(p, dir)] = b
			}
		}
		if len(db) == 0 {
			continue
		}
		pkgs, _, err := rpmdb.Read(db)
		r := &result{strings.TrimSuffix(dir, "/"), pkgs, err}
		if best == nil || len(r.pkgs) > len(best.pkgs) {
			best = r
		}
	}
	if best == nil {
		return false, owners
	}
	if best.err != nil {
		a.Partial = true
		a.Gaps = append(a.Gaps, fmt.Sprintf("the rpm database in /%s could not be fully read (%v): "+
			"packages it holds may be missing from the inventory, and that is a gap rather than a clean result", best.at, best.err))
	}
	for _, rp := range best.pkgs {
		a.Packages = append(a.Packages, rpmPackage(rp, a.Platform.Distro, best.at))
		for _, f := range rp.Files {
			owners[strings.TrimPrefix(f, "/")] = "rpm:" + rp.Name
		}
	}
	// An empty database is not evidence of an empty image: the backstop
	// below reports it.
	return len(best.pkgs) > 0 || best.err != nil, owners
}

// rpmPackage converts an rpm header to the asset model. Version is the
// package's [epoch:]version-release, which is what advisories compare.
func rpmPackage(rp rpmdb.Package, distro, at string) asset.Package {
	p := asset.Package{
		Name:          rp.Name,
		Version:       rp.EVR(),
		Type:          "rpm",
		Origin:        asset.OriginImage,
		SourceName:    rp.SourceName(),
		SourceVersion: rp.SourceEVR(),
		Module:        rp.Modularity,
		Arch:          rp.Arch,
		Locations:     []string{at},
	}
	if rp.License != "" {
		p.Licenses = []string{rp.License}
	}
	ns := purlNamespace(distro)
	q := "?arch=" + rp.Arch
	if rp.Epoch != nil {
		q += "&epoch=" + strconv.Itoa(*rp.Epoch)
	}
	p.PURL = fmt.Sprintf("pkg:rpm/%s/%s@%s-%s%s", ns, rp.Name, rp.Version, rp.Release, q)
	p.ID = p.Type + ":" + p.Name + "." + rp.Arch + ":" + p.Version
	return p
}

// purlNamespace is the package-url namespace for an rpm distribution.
func purlNamespace(distro string) string {
	switch distro {
	case "rhel":
		return "redhat"
	case "sles", "sled", "sle-micro", "suse":
		return "suse"
	case "opensuse-leap", "opensuse-tumbleweed", "opensuse":
		return "opensuse"
	case "amzn":
		return "amazon"
	case "ol":
		return "oracle"
	case "":
		return "unknown"
	}
	return distro
}

// contentSets reads the repository list from a Red Hat buildinfo file. Two
// shapes exist: content_manifests/*.json (with content_sets beside other
// image metadata) and content-sets.json.
func contentSets(b []byte) []string {
	var doc struct {
		ContentSets []string `json:"content_sets"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	return doc.ContentSets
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

// markManaged records which language packages and programs an OS package
// installed. Distributions patch these in place (Red Hat's
// python3-setuptools-53.0.0-13.el9 carries fixes upstream released in 70.0)
// while the upstream version inside stays the same, so judging them by
// upstream advisories reports flaws the distribution has already fixed. A
// package is managed when its metadata directory or a file in it, or for a
// program the program itself, belongs to an OS package.
func markManaged(a *asset.Asset, owners map[string]string) {
	if len(owners) == 0 {
		return
	}
	for i := range a.Packages {
		p := &a.Packages[i]
		if p.Type == "deb" || p.Type == "rpm" || p.Type == "apk" || p.ManagedBy != "" {
			continue
		}
		for _, loc := range p.Locations {
			loc = strings.TrimPrefix(loc, "/")
			// A library inside an archive belongs to whoever owns the archive.
			if i := strings.Index(loc, "!/"); i >= 0 {
				loc = loc[:i]
			}
			for _, c := range []string{loc, loc + "/METADATA", loc + "/PKG-INFO", loc + "/package.json"} {
				if o := owners[c]; o != "" {
					p.ManagedBy = o
				}
			}
		}
	}
}
