package main

import (
	"errors"
	"flag"

	"github.com/radmike78/scanner/pkg/report"
)

func verifyModelCmd(args []string) error {
	fs := flag.NewFlagSet("verify-model", flag.ContinueOnError)
	base := fs.String("snapshot", "", "inventory snapshot")
	asset := fs.String("asset", "", "exact AI asset")
	model := fs.String("model", "", "exact inventory model name")
	artifact := fs.String("artifact", "", "inert local model file")
	envelope := fs.String("envelope", "", "DSSE in-toto JSON envelope")
	key := fs.String("key", "", "independently trusted Ed25519 public key")
	builder := fs.String("builder", "", "approved SLSA builder HTTPS identifier")
	out := fs.String("output", "", "new private snapshot")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *base == "" || *asset == "" || *model == "" || *artifact == "" || *envelope == "" || *key == "" || *builder == "" || *out == "" {
		return errors.New("verify-model requires --snapshot --asset --model --artifact --envelope --key --builder --output")
	}
	snapshot, err := regularInput(*base)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	doc, err := regularInput(*envelope)
	if err != nil {
		return err
	}
	defer doc.Close()
	pub, err := regularInput(*key)
	if err != nil {
		return err
	}
	defer pub.Close()
	file, err := regularInput(*artifact)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	data, err := report.VerifyModel(snapshot, file, doc, pub, report.ModelTarget{Asset: *asset, Name: *model, Builder: *builder, Size: info.Size()})
	if err != nil {
		return err
	}
	after, err := file.Stat()
	if err != nil || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		return errors.New("artifact changed during verification")
	}
	return saveSnapshot(*out, data)
}
