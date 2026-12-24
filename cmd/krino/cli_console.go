package main

import (
	"os"
	"os/user"
	"path/filepath"

	"github.com/radmike78/scanner/pkg/access"
)

// What the console keeps (accepted risks, where alerts go, scans that
// repeat, its settings) is kept in files in one directory. The commands
// that manage those things from a terminal work on the same files, so
// that the console and the command line are two ways to the same thing
// and never two copies of it.

// consoleHome returns the console's directory, making it if it is not
// there, readable by its owner only.
func consoleHome(dir string) (string, error) {
	dir, err := uiDir(dir)
	if err != nil {
		return "", err
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return "", err
	}
	return dir, os.MkdirAll(dir, 0o700)
}

// terminalUser is who is typing: the account's name on this machine.
func terminalUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	return "someone at a terminal"
}

// terminalNote records in the console's activity record what was done
// from a terminal, so that the record does not depend on which way in was
// used.
func terminalNote(dir, action, target, outcome, detail string) error {
	a := &access.Activity{Path: filepath.Join(dir, uiActivityFile)}
	return a.Record(access.Event{Who: terminalUser(), Role: "at a terminal on the machine", Action: action, Target: target, Outcome: outcome, Detail: detail, From: "command line"})
}
