package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/radmike78/scanner/pkg/accept"
)

const acceptUsage = `usage: krino accept add --vulnerability CVE-2026-1234 --reason "WHY" --owner WHO --until 2027-03-01
                        [--where IMAGE] [--package NAME]
       krino accept list [--format text|json]
       krino accept remove ID

An accepted risk is a vulnerability somebody has decided to live with
until a date. It is left out of the plan and listed on its own, in the
console and in krino assess alike. --dir names the console's directory
when it is not the usual one.`

// acceptedPath is where accepted risks are kept: the console's own list.
func acceptedPath(dir string) string { return filepath.Join(dir, "accepted.json") }

// acceptCmd manages accepted risks from a terminal. It works on the list
// the console keeps, so what is accepted in one is accepted in the other.
func acceptCmd(out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New(acceptUsage)
	}
	verb := args[0]
	fl := flag.NewFlagSet("accept", flag.ContinueOnError)
	dir := fl.String("dir", "", "where the console keeps its lists (default: ~/.local/state/krino/console)")
	vuln := fl.String("vulnerability", "", "the vulnerability's number, such as CVE-2026-1234")
	where := fl.String("where", "", "the image it is accepted in, by name without a tag (default: everywhere)")
	pkg := fl.String("package", "", "only in this package (default: any)")
	reason := fl.String("reason", "", "why it is acceptable for now, in a sentence. An auditor will read it")
	owner := fl.String("owner", "", "the person or team that answers for the risk")
	until := fl.String("until", "", "the date it ends, as 2027-03-01. It can run for a year at most")
	format := fl.String("format", "text", "for list: text or json")
	words, rest := leading(args[1:])
	if err := fl.Parse(rest); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New(acceptUsage)
	}
	home, err := consoleHome(*dir)
	if err != nil {
		return err
	}
	store := &accept.Store{Path: acceptedPath(home)}
	now := time.Now().UTC()
	switch verb {
	case "list":
		if len(words) != 0 {
			return errors.New(acceptUsage)
		}
		list, err := store.List()
		if err != nil {
			return err
		}
		if *format == "json" {
			if list == nil {
				list = []accept.Risk{}
			}
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(list)
		}
		if *format != "text" {
			return fmt.Errorf("--format is text or json, not %q", *format)
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "No risks are accepted.")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tVULNERABILITY\tWHERE\tUNTIL\tANSWERED FOR BY\tREASON")
		for _, r := range list {
			place := r.Where
			if place == "" {
				place = "everywhere"
			}
			if r.Package != "" {
				place += ", in " + r.Package
			}
			end := r.Until.Format("2 Jan 2006")
			if r.Expired(now) {
				end += " (ended)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Vulnerability, place, end, r.Owner, r.Reason)
		}
		return tw.Flush()
	case "add":
		if len(words) != 0 {
			return errors.New(acceptUsage)
		}
		day, err := time.Parse("2006-01-02", *until)
		if err != nil {
			return errors.New("give the date it ends with --until, as 2027-03-01. Nothing is accepted without an end")
		}
		risk := accept.Risk{Vulnerability: *vuln, Where: *where, Package: *pkg, Reason: *reason, Owner: *owner,
			By: terminalUser(), At: now, Until: day.Add(24*time.Hour - time.Second)}
		if err := risk.Check(now); err != nil {
			return err
		}
		place := risk.Where
		if place == "" {
			place = "everywhere"
		}
		// Recorded first: a decision like this is not made off the record.
		if err := terminalNote(home, "accepted a risk", risk.Vulnerability, "ok", "in "+place+", until "+day.Format("2 Jan 2006")+", answered for by "+risk.Owner+": "+risk.Reason); err != nil {
			return fmt.Errorf("it could not be recorded, so it was not done: %w", err)
		}
		saved, err := store.Add(risk)
		if err != nil {
			_ = terminalNote(home, "accepted a risk", risk.Vulnerability, "failed", err.Error())
			return err
		}
		fmt.Fprintf(out, "Accepted %s in %s until %s. It is %s; krino accept remove %s ends it sooner.\n", saved.Vulnerability, place, day.Format("2 Jan 2006"), saved.ID, saved.ID)
		return nil
	case "remove":
		if len(words) != 1 || !uiID.MatchString(words[0]) {
			return errors.New(acceptUsage)
		}
		gone, err := store.Remove(words[0])
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no accepted risk is called %s. krino accept list shows them", words[0])
		}
		if err != nil {
			return err
		}
		if err := terminalNote(home, "ended the acceptance of a risk", gone.Vulnerability, "ok", "it was accepted by "+gone.By+" until "+gone.Until.Format("2 Jan 2006")); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s is no longer accepted. The next scan counts it again.\n", gone.Vulnerability)
		return nil
	}
	return errors.New(acceptUsage)
}

// acceptedFor returns the file of accepted risks an assessment uses: the
// one named, or the console's own list when there is one. "none" names
// none. said is what to tell the person when the list was found without
// their asking.
func acceptedFor(named string) (path, said string) {
	switch named {
	case "none":
		return "", ""
	case "":
		home, err := uiDir("")
		if err != nil {
			return "", ""
		}
		path = acceptedPath(home)
		list, err := accept.Read(path)
		if err != nil || len(list) == 0 {
			return "", ""
		}
		return path, fmt.Sprintf("%s recorded in %s: left out of the plan and listed on their own (--accepted none to count them)", count(len(list), "accepted risk is", "accepted risks are"), path)
	}
	return named, ""
}
