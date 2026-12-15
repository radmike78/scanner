package main

import (
	"errors"
	"io"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/pkg/report"
)

func (opts imageArchive) read(input, sig, key, policy io.Reader, app string, now time.Time) (out *report.Portfolio, failure error) {
	var archive *evidencebatch.Archive
	open := func(snapshot, policy string) (report.ImageOriginals, error) {
		var err error
		archive, err = evidencebatch.OpenArchive(opts.path, opts.key, opts.tenant, opts.source, snapshot, policy)
		if err != nil {
			return nil, err
		}
		if opts.extract {
			if err := archive.Restore(opts.restore); err != nil {
				return nil, err
			}
		}
		return archive.Original, nil
	}
	p, err := report.ReadVerifiedImagePortfolio(input, sig, key, policy, app, now, open)
	if archive != nil {
		defer func() {
			if cleanup := archive.Close(); cleanup != nil {
				out = nil
				failure = errors.Join(failure, cleanup)
			}
		}()
	}
	if err != nil {
		return nil, err
	}
	if archive == nil || archive.Finish(p.Authentication.ValidUntil) != nil {
		return nil, errors.New("cannot verify or publish private evidence archive, check validity, permissions and destination")
	}
	return p, nil
}
