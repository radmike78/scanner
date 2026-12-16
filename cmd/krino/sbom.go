package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/supply"
	"github.com/radmike78/scanner/pkg/provenance"
	"github.com/radmike78/scanner/pkg/report"
)

func fileRecord(path string) (report.FileRecord, error) {
	b, err := fileguard.Read(path, 4<<20, false)
	if err != nil {
		return report.FileRecord{}, err
	}
	r, err := report.ReadFiles(b)
	if err != nil || r.Captured.After(time.Now()) {
		return report.FileRecord{}, errors.New("invalid or future-dated file inventory")
	}
	return r, nil
}

func sbomCmd(out io.Writer, args []string) error {
	usage := errors.New("sbom requires generate, verify, reassess or compare")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("sbom "+args[0], flag.ContinueOnError)
	parse := func() error {
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return usage
		}
		return nil
	}
	write := func(v any) error {
		data, err := json.Marshal(v, json.Deterministic(true))
		if err != nil {
			return err
		}
		_, err = out.Write(append(data, '\n'))
		return err
	}
	switch args[0] {
	case "generate":
		tool := fs.String("syft", "", "absolute path to pinned Syft 1.57.2")
		app := fs.String("application", "", "application name")
		target := fs.String("artifact", "", "approved local .whl or package-lock.json")
		dest := fs.String("output", "", "new private results file")
		if err := parse(); err != nil {
			return err
		}
		if *dest == "" || *app == "" || *target == "" || *tool == "" {
			return errors.New("required flags --syft --artifact --application --output")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		defer cancel()
		data, err := supply.Generate(ctx, *tool, *target, *app)
		if err != nil {
			return err
		}
		r, err := report.ReadFiles(data)
		if err != nil {
			return err
		}
		if err = saveSnapshot(*dest, data); err != nil {
			return err
		}
		return write(r)
	case "verify":
		path := fs.String("artifact", "", "exact artifact bytes")
		key := fs.String("key", "", "independently trusted PKIX public key PEM")
		pin := fs.String("key-sha256", "", "SHA-256 of public DER, out of band")
		sig := fs.String("signature", "", "private Cosign v0.3 blob bundle")
		input := fs.String("input", "", "file results envelope, requires --attestation")
		proof := fs.String("attestation", "", "private CycloneDX attestation bundle, requires --input")
		if err := parse(); err != nil {
			return err
		}
		if (*proof == "") != (*input == "") {
			return errors.New("both --attestation and --input required for SBOM verification")
		}
		artifact, err := fileguard.Read(*path, 128<<20, false)
		if err != nil {
			return err
		}
		pub, err := fileguard.Read(*key, 4096, false)
		if err != nil {
			return err
		}
		signature, err := fileguard.Read(*sig, 4096, false)
		if err != nil {
			return err
		}
		var att, bom []byte
		if *proof != "" {
			r, err := fileRecord(*input)
			if err != nil {
				return err
			}
			bom = r.Documents["cyclonedx"]
			if len(bom) == 0 {
				return errors.New("CycloneDX document missing")
			}
			att, err = fileguard.Read(*proof, 4<<20, false)
			if err != nil {
				return err
			}
		}
		confirmed, err := provenance.VerifyPrivate(artifact, pub, signature, att, bom, *pin)
		if err != nil {
			return err
		}
		return write(confirmed)
	case "reassess":
		previous := fs.String("previous", "", "previous file results envelope")
		input := fs.String("input", "", "new externally adjudicated file results")
		key := fs.String("key", "", "trusted independent reviewer public key")
		pin := fs.String("key-sha256", "", "out-of-band SHA-256 pin of the reviewer's public DER")
		signature := fs.String("signature", "", "Cosign signature bundle over the complete new results envelope")
		dest := fs.String("output", "", "new retained results version")
		if err := parse(); err != nil {
			return err
		}
		old, err := fileguard.Read(*previous, 4<<20, false)
		if err != nil {
			return err
		}
		data, err := fileguard.Read(*input, 4<<20, false)
		if err != nil {
			return err
		}
		pub, err := fileguard.Read(*key, 4096, false)
		if err != nil {
			return err
		}
		sig, err := fileguard.Read(*signature, 4096, false)
		if err != nil {
			return err
		}
		proof, err := provenance.VerifyPrivate(data, pub, sig, nil, nil, *pin)
		if err != nil {
			return err
		}
		p, err := report.ReassessFiles(old, data, time.Now())
		if err != nil {
			return fmt.Errorf("review must be current, newer and cover the same original inventory with changed intelligence: %w", err)
		}
		if *dest == "" {
			return errors.New("missing --output for review history")
		}
		if err = saveSnapshot(*dest, data); err != nil {
			return err
		}
		return write(map[string]any{"review_signature": proof, "assessment": p, "coverage": "Imported partial observations only. Absence cannot close findings. Verify current deployment separately."})
	case "compare":
		before := fs.String("before", "", "baseline results")
		after := fs.String("after", "", "candidate results")
		obs := fs.String("observations", "", "optional certifi lab observations JSON")
		if err := parse(); err != nil {
			return err
		}
		a, err := fileRecord(*before)
		if err != nil {
			return err
		}
		b, err := fileRecord(*after)
		if err != nil {
			return err
		}
		if a.Application != b.Application {
			return errors.New("application mismatch")
		}
		change := func(left, right report.FileRecord) []string {
			other := map[string]bool{}
			for _, p := range right.Inventory.Packages {
				other[p.PURL] = true
			}
			diff := []string{}
			for _, p := range left.Inventory.Packages {
				if !other[p.PURL] {
					diff = append(diff, p.PURL)
				}
			}
			return diff
		}
		result := map[string]any{"before": a, "after": b, "added": change(b, a), "removed": change(a, b), "production_authorized": false, "independent_validation": "required", "coverage": "File inventory only. No vulnerability coverage or proof of current deployment."}
		if *obs != "" {
			failed, err := attachTrial(result, *obs, a, b)
			if err != nil {
				return err
			}
			if err = write(result); err != nil {
				return err
			}
			if failed {
				return fmt.Errorf("candidate blocked by required checks")
			}
			return nil
		}
		return write(result)
	}
	return usage
}
