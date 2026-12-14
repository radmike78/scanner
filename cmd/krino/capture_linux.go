package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"github.com/radmike78/scanner/pkg/report"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Capture a stable dpkg database beneath an explicitly selected guest
// root. Never invoke the guest's tools or accept guest-controlled paths.
func captureDebian(args []string) error {
	fs := flag.NewFlagSet("capture-dpkg", flag.ContinueOnError)
	dir := fs.String("root", "", "absolute authorized Linux guest root")
	out := fs.String("output", "", "new private inventory file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fail := errors.New("stable installed package inventory unavailable")
	if fs.NArg() != 0 || *out == "" || !filepath.IsAbs(*dir) || filepath.Clean(*dir) != *dir {
		return fail
	}
	real, err := filepath.EvalSymlinks(*dir)
	if err != nil || real != *dir {
		return fail
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		return fail
	}
	defer root.Close()
	read := func() ([]byte, error) {
		for _, p := range []string{"var", "var/lib", "var/lib/dpkg", "var/lib/dpkg/updates"} {
			fi, e := root.Lstat(p)
			if e != nil || !fi.IsDir() {
				return nil, fail
			}
		}
		updates, e := root.OpenFile("var/lib/dpkg/updates", syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, fail
		}
		defer updates.Close()
		if _, e = updates.Readdirnames(1); e != io.EOF {
			return nil, fail
		}
		const path = "var/lib/dpkg/status"
		fi, e := root.Lstat(path)
		if e != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > 4<<20 {
			return nil, fail
		}
		f, e := root.OpenFile(path, syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, fail
		}
		defer f.Close()
		same, e := f.Stat()
		if e != nil || !os.SameFile(fi, same) {
			return nil, fail
		}
		data, e := io.ReadAll(io.LimitReader(f, 4<<20+1))
		if e != nil || int64(len(data)) != fi.Size() {
			return nil, fail
		}
		return data, nil
	}
	b, err := read()
	if err != nil {
		return fail
	}
	projection, err := report.InstalledDebian(b)
	if err != nil {
		return fail
	}
	after, err := read()
	if err != nil || !bytes.Equal(after, b) {
		return fail
	}
	if err := saveSnapshot(*out, projection); err != nil {
		return err
	}
	_, err = fmt.Printf("dpkg-query sha256=%x installed=%d\n", sha256.Sum256(projection), bytes.Count(projection, []byte("\n")))
	return err
}
