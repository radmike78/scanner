package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/playbook"
)

const fixUsage = `usage: krino fix IMAGE              scan the image and list the fixes Krino can carry out
       krino fix IMAGE --step N     carry out fix N: build the fixed image and prove it

A fix updates only the affected packages, in a new image beside the one
you have, and scans that image again to prove it. Nothing is published
and nothing is deployed. It is what "Fix this now" does in krino ui.
It needs Ansible and Podman on this machine, and does not run as root.`

// What a fix is made of, so that a test can stand in for each part: the
// programs it needs, and the scan that says what there is to fix.
var (
	fixTools = func() (ansible, podman string) {
		ansible, _ = exec.LookPath("ansible-playbook")
		podman, _ = exec.LookPath("podman")
		return ansible, podman
	}
	fixAssess = func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error {
		return assess(args, assessRun{ctx: ctx, log: log, done: done})
	}
)

// fixCmd is the console's "Fix this now" for someone at a terminal: it
// scans the image, and carries out the one fix that is named. It runs the
// same playbook the console runs, the same way.
func fixCmd(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), fixUsage); fs.PrintDefaults() }
	step := fs.Int("step", 0, "the fix to carry out, by its number in the list; without it the fixes are only listed")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory data")
	path := fs.String("file", "", "integrations file, for a registry that needs signing in to")
	accepted := fs.String("accepted", "", "the list of accepted risks to leave out; by default the console's, \"none\" for no list")
	keep := fs.String("keep", "", "keep the playbooks Krino wrote in this directory, to read or to run again by hand")
	dir := fs.String("dir", "", "the console's directory, where what was done is recorded")
	allowRoot := fs.Bool("allow-root", false, "run even as root, and let the fix run as root; not recommended")
	showLog := fs.Bool("log", false, "show everything Ansible prints, not only the steps")
	var build multiFlag
	fs.Var(&build, "build-option", "an extra option for podman build, for unusual networks (repeatable)")
	image, rest := "", args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		image, rest = args[0], args[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if image == "" || fs.NArg() != 0 {
		return errors.New(fixUsage)
	}
	if *step < 0 {
		return errors.New("--step is the number of a fix in the list, starting at 1")
	}
	if os.Geteuid() == 0 && !*allowRoot {
		return errors.New("krino fix does not run as root. Run it as your own user; if a fix needs more privileges, an administrator can run its playbook with krino_become (krino assess IMAGE --ansible DIR writes the playbooks)")
	}
	for _, o := range build {
		if !strings.HasPrefix(o, "--") || strings.ContainsAny(o, " \t\n") {
			return fmt.Errorf("--build-option %q is not a single podman option such as --network=host", o)
		}
	}
	ansible, podman := fixTools()
	if *step > 0 {
		// Said before the scan, not after it: the scan is the slow part.
		switch {
		case ansible == "" && podman == "":
			return errors.New("to carry out a fix, install Ansible and Podman on this machine. Without --step, krino fix lists the fixes; krino assess IMAGE --ansible DIR writes their playbooks")
		case ansible == "":
			return errors.New("to carry out a fix, install Ansible on this machine. Without --step, krino fix lists the fixes; krino assess IMAGE --ansible DIR writes their playbooks")
		case podman == "":
			return errors.New("to carry out a fix, install Podman on this machine. Without --step, krino fix lists the fixes; krino assess IMAGE --ansible DIR writes their playbooks")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scan := []string{image, "--report", "", "--db", *dbDir}
	if *path != "" {
		scan = append(scan, "--file", *path)
	}
	if *accepted != "" {
		scan = append(scan, "--accepted", *accepted)
	}
	var rep *plain.Report
	if err := fixAssess(ctx, scan, os.Stderr, func(r *plain.Report) error { rep = r; return nil }); err != nil {
		return err
	}
	if rep == nil {
		return errors.New("the scan produced no report")
	}
	wrote := playbook.Render(rep, time.Now().UTC())

	if *step == 0 {
		return listFixes(out, image, rep, wrote, *keep)
	}
	file, ok := wrote.ByRank[*step]
	if !ok {
		for _, s := range wrote.Skipped {
			if s.Rank == *step {
				return fmt.Errorf("fix %d needs a person: %s", *step, lowerInitial(s.Why))
			}
		}
		return fmt.Errorf("there is no fix %d for %s. krino fix %s lists them", *step, image, image)
	}

	// The playbooks go where the person asked, or somewhere of their own
	// that is cleared afterwards.
	books := *keep
	if books == "" {
		tmp, err := os.MkdirTemp("", "krino-fix-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		books = tmp
	} else if err := os.MkdirAll(books, 0o700); err != nil {
		return err
	}
	for _, f := range wrote.Files {
		data := f.Data
		if err := fileguard.Replace(filepath.Join(books, f.Name), func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
			return err
		}
	}

	// A fix changes something, so it is not started unless the record of
	// who asked for it can be written: the same rule as in the console.
	home, err := consoleHome(*dir)
	if err != nil {
		return err
	}
	what := fmt.Sprintf("image %s, step %d", image, *step)
	if err := terminalNote(home, "started a fix", what, "ok", ""); err != nil {
		return fmt.Errorf("Krino could not write its record of who did what, so it did not start the fix: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	title := ""
	for _, f := range rep.Fixes {
		if f.Rank == *step {
			title = f.Title
		}
	}
	fmt.Fprintf(out, "Fix %d: %s\n", *step, title)

	fixCtx, cancel := context.WithTimeout(ctx, uiFixMax)
	defer cancel()
	play := fixPlay{ansible: ansible, self: self, db: *dbDir, buildOptions: build, allowRoot: *allowRoot}
	var summary []string
	waiting := ""
	failure, err := play.run(fixCtx, filepath.Join(books, file), func(line, step, said string) {
		switch {
		case *showLog:
			fmt.Fprintln(out, line)
		case step != "":
			// A step is shown once it does something. The ones Ansible
			// skips, and the checks that only stop a fix that has gone
			// wrong, would read as things that were done.
			waiting = step
			if strings.HasPrefix(step, "Stop if ") || step == "Say what happened" {
				waiting = ""
			}
		case waiting != "" && (strings.HasPrefix(line, "ok: ") || strings.HasPrefix(line, "changed: ")):
			fmt.Fprintf(out, "  %s\n", waiting)
			waiting = ""
		}
		if said != "" {
			summary = append(summary, said)
		}
	})
	if err != nil {
		failure = "The playbook could not be started: " + err.Error() + "."
	}
	if failure != "" {
		_ = terminalNote(home, "fix finished", what, "failed", failure)
		if *keep == "" {
			return fmt.Errorf("the fix did not go through. %s\nNothing was changed in the image you have. To see everything Ansible printed, run it again with --log", failure)
		}
		return fmt.Errorf("the fix did not go through. %s\nNothing was changed in the image you have. The playbook is %s", failure, filepath.Join(books, file))
	}
	_ = terminalNote(home, "fix finished", what, "ok", "")
	fmt.Fprintln(out, "\nDone.")
	for _, s := range summary {
		fmt.Fprintf(out, "  %s\n", s)
	}
	if *keep != "" {
		fmt.Fprintf(out, "\nThe playbook is %s. To publish the fixed image, run it with -e krino_push_to=REGISTRY/REPO:TAG.\n", filepath.Join(books, file))
	} else {
		fmt.Fprintf(out, "\nTo publish the fixed image yourself: podman push, or keep the playbook with --keep DIR and run it with -e krino_push_to=REGISTRY/REPO:TAG.\n")
	}
	return nil
}

// listFixes prints the fixes for an image: the ones Krino can carry out,
// each with its number, and the ones that need a person.
func listFixes(out io.Writer, image string, rep *plain.Report, wrote playbook.Result, keep string) error {
	if keep != "" {
		if err := os.MkdirAll(keep, 0o700); err != nil {
			return err
		}
		for _, f := range wrote.Files {
			data := f.Data
			if err := fileguard.Replace(filepath.Join(keep, f.Name), func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
				return err
			}
		}
	}
	if len(rep.Fixes) == 0 {
		if n := len(rep.Accepted); n > 0 {
			fmt.Fprintf(out, "%s: nothing left to fix. %d accepted risk(s) are left out; --accepted none counts them.\n", image, n)
			return nil
		}
		fmt.Fprintf(out, "%s: nothing to fix.\n", image)
		return nil
	}
	can := 0
	for _, f := range rep.Fixes {
		if _, ok := wrote.ByRank[f.Rank]; !ok {
			continue
		}
		if can == 0 {
			fmt.Fprintf(out, "Fixes Krino can carry out for %s:\n\n", image)
		}
		can++
		closes := fmt.Sprintf("closes %d vulnerabilities", f.Closes)
		if f.Closes == 1 {
			closes = "closes 1 vulnerability"
		}
		fmt.Fprintf(out, "  %d. %s (%s, %s)\n", f.Rank, f.Title, strings.ToLower(f.Label), closes)
	}
	if can > 0 {
		fmt.Fprintf(out, "\nTo carry one out:  krino fix %s --step N\n", image)
		fmt.Fprintln(out, "It builds a fixed image beside the one you have and scans it again. Nothing is published or deployed.")
	} else {
		fmt.Fprintf(out, "%s: no fix here can be carried out by Krino.\n", image)
	}
	if len(wrote.Skipped) > 0 {
		fmt.Fprintln(out, "\nThese need a person:")
		for _, s := range wrote.Skipped {
			fmt.Fprintf(out, "  %d. %s: %s\n", s.Rank, s.Title, lowerInitial(s.Why))
		}
	}
	if keep != "" {
		fmt.Fprintf(out, "\nThe playbooks and their README are in %s.\n", keep)
	}
	return nil
}

// lowerInitial lowers the first letter, for a sentence that continues
// another.
func lowerInitial(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
