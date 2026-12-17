package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/assistant"
	"github.com/radmike78/scanner/pkg/report"
)

type imageArchive struct {
	path, key, tenant, source, restore string
	create, enabled, extract           bool
}

func reportCmd(w io.Writer, args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	snapshot := fs.String("snapshot", "", "local krino.snapshot/v1 JSON")
	bundle := fs.String("bundle", "", "local Krino bundle")
	previous := fs.String("previous", "", "earlier input of the same type")
	app := fs.String("application", "", "exact application label")
	index := fs.Int("finding-index", -1, "zero-based signed portfolio instance for local assistant context")
	format := fs.String("format", "json", "json, html, csv, xlsx, sarif, dashboard, assistant or catalog")
	var originals imageArchive
	fs.StringVar(&originals.path, "evidence-archive", "", "Linux private encrypted v2 originals archive, replay by default")
	fs.StringVar(&originals.key, "evidence-key", "", "private file containing a dedicated 32-byte archive key")
	fs.StringVar(&originals.tenant, "evidence-tenant", "", "trusted tenant binding for the archive")
	fs.StringVar(&originals.source, "retain-from", "", "create a new archive from this private directory of SHA-256 objects")
	fs.StringVar(&originals.restore, "restore-original", "", "restore one private object to a new file named by its SHA-256")
	policy := fs.String("coverage-policy", "", "trusted local krino.coverage/v1 or four-engine v2 inventory, enforces full coverage")
	producer := fs.String("snapshot-key", "", "trusted snapshot producer Ed25519 public key in PEM format")
	sig := fs.String("snapshot-signature", "", "binary detached Ed25519 signature for --snapshot")
	priorSig := fs.String("previous-signature", "", "binary detached Ed25519 signature for --previous")
	review := fs.String("review", "", "local signed krino.review/v1 decisions")
	key := fs.String("review-key", "", "independently trusted Ed25519 public key in PEM format")
	signature := fs.String("review-signature", "", "detached Ed25519 signature in binary format")
	pack := fs.String("rule-pack", "", "local approved krino.practice-pack/v1 JSON")
	packSig := fs.String("rule-signature", "", "detached binary Ed25519 pack signature")
	version := fs.String("practice-catalog", "", "built-in practice catalog for offline replay")
	priorVersion := fs.String("previous-practice-catalog", "", "catalog used for the earlier snapshot")
	oldPack := fs.String("previous-rule-pack", "", "approved practice pack for the earlier snapshot")
	oldPackSig := fs.String("previous-rule-signature", "", "detached signature for --previous-rule-pack")
	packKey := fs.String("rule-key", "", "independently trusted rule approver public key in PEM format")
	require := fs.Bool("require-complete", false, "fail after writing if the current scope has incomplete coverage")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if (*format == "assistant") != (*index >= 0) {
		return errors.New("assistant format requires --finding-index")
	}
	if *format == "catalog" {
		allowed := 1
		if *version != "" {
			allowed++
		}
		if fs.NArg() != 0 || fs.NFlag() != allowed {
			return errors.New("catalog accepts only --format catalog and optional --practice-catalog")
		}
		return report.WritePracticeCatalog(w, *version)
	}
	if fs.NArg() != 0 || (*snapshot == "") == (*bundle == "") {
		return errors.New("report requires exactly one --snapshot FILE or --bundle FILE")
	}
	native := *bundle != ""
	verified, reviewed := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "evidence-archive", "evidence-key", "evidence-tenant", "retain-from", "restore-original":
			originals.enabled = true
			verified = true
			if f.Name == "restore-original" {
				originals.extract = true
			}
			if f.Name == "retain-from" {
				originals.create = true
			}
		case "coverage-policy", "snapshot-key", "snapshot-signature", "previous-signature":
			verified = true
		case "review", "review-key", "review-signature":
			reviewed = true
		}
	})
	if *format == "assistant" && (!verified || originals.create || originals.extract) {
		return errors.New("assistant requires a signed assessment without archive mutations")
	}
	if verified && (native || *policy == "" || *producer == "" || *sig == "" || (*previous == "") != (*priorSig == "")) {
		return errors.New("verified reporting requires --snapshot, --coverage-policy, --snapshot-key, --snapshot-signature and a --previous-signature for any comparison")
	}
	if originals.enabled && (originals.path == "" || originals.key == "" || originals.tenant == "" || originals.create && originals.source == "" || *previous != "") {
		return errors.New("original evidence requires a single verified image snapshot, --evidence-archive, --evidence-key and --evidence-tenant")
	}
	if originals.extract && (originals.restore == "" || originals.create || *app != "" || reviewed || *version != "" || *pack != "" || *packKey != "" || *packSig != "" || *priorVersion != "" || *oldPack != "" || *oldPackSig != "" || *format != "json") {
		return errors.New("restore requires a new digest-named file and unfiltered JSON replay without additional policies")
	}
	now := time.Now()
	open := regularInput
	read := func(path, sigPath string) (*report.Portfolio, error) {
		f, err := open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if !verified {
			return report.ReadPortfolio(f, native, *app)
		}
		signature, err := open(sigPath)
		if err != nil {
			return nil, err
		}
		defer signature.Close()
		pub, err := open(*producer)
		if err != nil {
			return nil, err
		}
		defer pub.Close()
		inventory, err := open(*policy)
		if err != nil {
			return nil, err
		}
		defer inventory.Close()
		if originals.enabled {
			return originals.read(f, signature, pub, inventory, *app, now)
		}
		return report.ReadVerifiedPortfolio(f, signature, pub, inventory, *app, now)
	}
	path := *snapshot
	if native {
		path = *bundle
	}
	p, err := read(path, *sig)
	if err != nil {
		return err
	}
	if *priorVersion != "" && *previous == "" {
		return errors.New("previous catalog requires an earlier assessment")
	}
	if *version != "" {
		if err := p.ReplayPractices(*version); err != nil {
			return err
		}
	}
	previousPack := *oldPack != "" || *oldPackSig != ""
	if previousPack && *previous == "" {
		return errors.New("previous rules require an earlier snapshot")
	}
	applyPack := func(portfolio *report.Portfolio, packPath, sigPath string) error {
		var files [3]*os.File
		for i, path := range []string{packPath, sigPath, *packKey} {
			if path == "" {
				return errors.New("rule approval requires --rule-pack, --rule-signature and --rule-key")
			}
			f, err := open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			files[i] = f
		}
		return portfolio.ApplyPracticePack(files[0], files[1], files[2], now)
	}
	if *pack != "" || *packSig != "" || *packKey != "" && !previousPack {
		if err = applyPack(p, *pack, *packSig); err != nil {
			return err
		}
	}
	if reviewed {
		var files [3]*os.File
		for i, path := range []string{*review, *signature, *key} {
			if path == "" {
				return errors.New("review requires --review, --review-signature and --review-key")
			}
			f, err := open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			files[i] = f
		}
		if err := p.ApplyReview(files[0], files[1], files[2], now); err != nil {
			return err
		}
	}
	if *previous != "" {
		old, err := read(*previous, *priorSig)
		if err != nil {
			return fmt.Errorf("previous report: %w", err)
		}
		if *priorVersion != "" {
			if err := old.ReplayPractices(*priorVersion); err != nil {
				return err
			}
		}
		if previousPack {
			if err := applyPack(old, *oldPack, *oldPackSig); err != nil {
				return err
			}
		}
		if err := p.Compare(old); err != nil {
			return err
		}
	}
	if *format == "assistant" {
		err = assistant.WriteFinding(w, p, *index)
	} else if *format == "dashboard" {
		err = console.Render(w, p, console.Session{})
	} else {
		err = p.Write(w, *format)
	}
	if err != nil {
		return err
	}
	if p.Authentication != nil && p.Authentication.Gaps > 0 {
		return fmt.Errorf("incomplete coverage for %d runs across the full policy", p.Authentication.Gaps)
	}
	if *require && p.Totals.Gaps > 0 {
		return fmt.Errorf("incomplete coverage for %d expected runs", p.Totals.Gaps)
	}
	return nil
}

// importResultsCmd selects expected evidence only and never invokes a scanner.
func importResultsCmd(w io.Writer, args []string) error {
	fs := flag.NewFlagSet("import-results", flag.ContinueOnError)
	var scope report.ResultScope
	selected := false
	fs.Func("scanners", "expected saved reports, comma-separated (default krino,trivy,grype,clair)", func(value string) error {
		if selected || len(value) > 64 {
			return errors.New("use one comma-separated scanner list")
		}
		selected = true
		var err error
		scope, err = report.SelectScanners(strings.Split(value, ","))
		return err
	})
	destination := fs.String("output", "", "new private snapshot file (default stdout)")
	path := fs.String("input", "", "local krino.results/v1 file to normalize to krino.snapshot/v1")
	require := fs.Bool("require-complete", false, "return failure after export for incomplete coverage")
	manifest := fs.String("manifest", "", "platform manifest or Syft file sha256 digest for separate reports")
	app := fs.String("application", "", "application for separate reports")
	at := fs.String("captured", "", "RFC3339 evidence capture time for separate reports")
	paths := map[string]string{}
	for _, format := range []string{"trivy", "grype", "clair", "krino", "syft", "cyclonedx", "spdx", "openvex", "xccdf", "oval"} {
		fs.Func(format, "local "+format+" evidence file", func(path string) error {
			if path == "" || paths[format] != "" {
				return errors.New("expected one file per format")
			}
			paths[format] = path
			return nil
		})
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || (*path != "" && (len(paths) > 0 || *manifest != "" || *app != "" || *at != "")) {
		return errors.New("use either --input or separate report files")
	}
	var buf bytes.Buffer
	if *destination != "" {
		w = &buf
	}
	var gaps int
	var err error
	if *path != "" {
		f, e := regularInput(*path)
		if e != nil {
			return e
		}
		defer f.Close()
		gaps, err = scope.ImportResults(f, w)
	} else {
		when, e := time.Parse(time.RFC3339, *at)
		if e != nil || when.After(time.Now()) || *app == "" || *manifest == "" || len(paths) == 0 {
			return errors.New("import-results requires --input FILE or --manifest DIGEST --application NAME --captured TIMESTAMP and report files")
		}
		files := map[string][]byte{}
		remaining := int64(4 << 20)
		for format, path := range paths {
			f, e := regularInput(path)
			if e != nil {
				return e
			}
			b, e := io.ReadAll(io.LimitReader(f, remaining+1))
			if closeErr := f.Close(); e != nil || closeErr != nil || int64(len(b)) > remaining {
				return errors.New("cannot read bounded external evidence")
			}
			remaining -= int64(len(b))
			files[format] = b
		}
		gaps, err = scope.ImportFiles(*manifest, *app, when, files, w)
	}
	if err != nil {
		return err
	}
	if *destination != "" {
		if err := saveSnapshot(*destination, buf.Bytes()); err != nil {
			return errors.New("cannot publish snapshot to new private file")
		}
	}
	if *require && gaps > 0 {
		return fmt.Errorf("incomplete coverage for %d expected runs", gaps)
	}
	return nil
}

// Publish a complete file without replacing the input, an earlier snapshot
// or a symlink. The output directory must be trusted and support hard links.
func saveSnapshot(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".krino-snapshot-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

func regularInput(path string) (*os.File, error) {
	f, err := fileguard.Open(path, 256<<20, false)
	if err != nil {
		return nil, errors.New("expected regular results file up to 256 MiB")
	}
	return f, nil
}

func attachCmd(args []string) error {
	fs := flag.NewFlagSet("attach-evidence", flag.ContinueOnError)
	format := fs.String("format", "collection", "collection, xccdf, oval, ckl, oscal or poam")
	files := fs.String("packages", "", "local dpkg-query, dpkg-status, rpm-query or DISM inventory")
	approval := fs.String("approval", "", "reviewed XCCDF scope")
	sig := fs.String("approval-signature", "", "detached Ed25519 approval signature")
	key := fs.String("approval-key", "", "trusted review public key")
	content := fs.String("benchmark", "", "approved inert benchmark file")
	asset := fs.String("asset", "", "exact target asset ID required for controls")
	base := fs.String("snapshot", "", "unsigned inventory snapshot")
	input := fs.String("input", "", "local collection or saved control evidence")
	dest := fs.String("output", "", "new private file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dest == "" || *base == "" || *input == "" {
		return errors.New("attach-evidence requires --snapshot FILE --input FILE --output NEW_FILE")
	}
	s, err := regularInput(*base)
	if err != nil {
		return err
	}
	defer s.Close()
	f, err := regularInput(*input)
	if err != nil {
		return err
	}
	defer f.Close()
	var data []byte
	if *approval != "" || *sig != "" || *key != "" || *content != "" {
		if *format != "xccdf" || *asset == "" || *files != "" {
			return errors.New("benchmark approval requires XCCDF and an asset")
		}
		var inputs []*os.File
		for _, path := range []string{*content, *approval, *sig, *key} {
			if path == "" {
				return errors.New("benchmark, approval, signature and key are required together")
			}
			file, e := regularInput(path)
			if e != nil {
				return e
			}
			defer file.Close()
			inputs = append(inputs, file)
		}
		data, err = report.AttachApprovedXCCDF(s, f, inputs[0], inputs[1], inputs[2], inputs[3], *asset, time.Now())
	} else if *format == "collection" {
		if *asset != "" {
			return errors.New("collection includes asset identities")
		}
		if *files != "" {
			inventory, e := regularInput(*files)
			if e != nil {
				return e
			}
			defer inventory.Close()
			data, err = report.CollectWithPackages(s, f, inventory)
		} else {
			data, err = report.CollectEvidence(s, f)
		}
	} else {
		if *files != "" {
			return errors.New("package exports require collection format")
		}
		if *asset == "" {
			return errors.New("saved controls require --asset")
		}
		data, err = report.AttachControls(s, f, *format, *asset)
	}
	if err != nil {
		return err
	}
	return saveSnapshot(*dest, data)
}

func poamCmd(args []string) error {
	fs := flag.NewFlagSet("poam", flag.ContinueOnError)
	base := fs.String("snapshot", "", "local assessment snapshot")
	plan := fs.String("plan", "", "digest-bound action plan")
	dest := fs.String("output", "", "new private OSCAL 1.1.3 POA&M file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *base == "" || *plan == "" || *dest == "" {
		return errors.New("poam requires --snapshot FILE --plan FILE --output NEW_FILE")
	}
	s, err := regularInput(*base)
	if err != nil {
		return err
	}
	defer s.Close()
	f, err := regularInput(*plan)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := report.ExportPOAM(s, f, time.Now())
	if err != nil {
		return err
	}
	return saveSnapshot(*dest, data)
}
