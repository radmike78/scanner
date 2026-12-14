package main

import (
	"errors"
	"os"

	"github.com/radmike78/scanner/pkg/autofix"
)

// Proposal files contain workload configuration. Never truncate a prior
// review, follow a destination link or leave a mixture of two proposals.
func writeProposal(dir string, p *autofix.Proposal) (err error) {
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return errors.New("use a private proposal directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var created []string
	defer func() {
		if err != nil {
			for _, name := range created {
				err = errors.Join(err, root.Remove(name))
			}
		}
	}()
	for _, file := range []struct{ name, body string }{
		{"Containerfile", p.Contents},
		{"COMMIT_MSG.txt", p.CommitMessage},
		{"PULL_REQUEST.md", p.Body},
		{"BRANCH.txt", p.Branch + "\n"},
	} {
		f, openErr := root.OpenFile(file.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if openErr != nil {
			return openErr
		}
		created = append(created, file.name)
		_, err = f.WriteString(file.body)
		if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return nil
}
