package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/privatefile"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/notify"
)

const alertUsage = `usage: krino alert add NAME --kind slack|teams|webhook (--secret-file FILE | --secret-stdin)
                       [--on-urgent=false] [--on-new=false]
       krino alert add NAME --kind jira --address https://yourcompany.atlassian.net --project SEC
                       [--issue-type Task] [--user EMAIL] (--secret-file FILE | --secret-stdin)
       krino alert add NAME --kind servicenow --address https://yourcompany.service-now.com
                       [--table incident] --user NAME (--secret-file FILE | --secret-stdin)
       krino alert list
       krino alert test NAME
       krino alert remove NAME

A place alerts go: a Slack or Teams channel or a webhook, told when a scan
finds something that needs someone now; or Jira or ServiceNow, where a
ticket is opened once for each such thing. The secret is the channel's
webhook address, or the token or password to sign in with. It is read
from a file only you can read, or from standard input, never from the
command line.

krino assess IMAGE --alert tells them after a scan. So does the console,
after every scan. --dir names the console's directory when it is not the
usual one.`

// terminalSender is what sends from a terminal. Tests put a stand-in here.
var terminalSender = func() *notify.Sender { return &notify.Sender{} }

// alertCmd manages where alerts go from a terminal. It works on the list
// the console keeps.
func alertCmd(out io.Writer, in io.Reader, args []string) error {
	if len(args) == 0 {
		return errors.New(alertUsage)
	}
	verb := args[0]
	fl := flag.NewFlagSet("alert", flag.ContinueOnError)
	dir := fl.String("dir", "", "where the console keeps its lists (default: ~/.local/state/krino/console)")
	kind := fl.String("kind", "", "slack, teams, webhook, jira or servicenow")
	address := fl.String("address", "", "for jira and servicenow: the address of the site")
	project := fl.String("project", "", "for jira: the project's key, such as SEC")
	issueType := fl.String("issue-type", "", "for jira: the kind of issue (default Task)")
	table := fl.String("table", "", "for servicenow: the table (default incident)")
	user := fl.String("user", "", "for jira and servicenow: who to sign in as")
	secretFile := fl.String("secret-file", "", "a file only you can read holding the webhook address, token or password")
	secretStdin := fl.Bool("secret-stdin", false, "read the webhook address, token or password from standard input")
	onUrgent := fl.Bool("on-urgent", true, "for slack, teams and webhook: tell it when a scan finds something to fix now")
	onNew := fl.Bool("on-new", true, "for slack, teams and webhook: tell it when a repeating scan finds something new")
	words, rest := leading(args[1:])
	if err := fl.Parse(rest); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New(alertUsage)
	}
	home, err := consoleHome(*dir)
	if err != nil {
		return err
	}
	a := alerter{dir: home, store: &notify.Store{Path: filepath.Join(home, "alerts.json")}, sender: terminalSender()}
	one := func() (notify.Destination, error) {
		if len(words) != 1 {
			return notify.Destination{}, errors.New(alertUsage)
		}
		d, ok := a.find(words[0])
		if !ok {
			return d, fmt.Errorf("no place for alerts is called %q. krino alert list shows them", words[0])
		}
		return d, nil
	}
	switch verb {
	case "list":
		if len(words) != 0 {
			return errors.New(alertUsage)
		}
		list, err := a.store.List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(out, "Alerts go nowhere yet. krino alert add NAME --kind slack ... adds a place.")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tKIND\tWHERE\tWHEN\tLAST USED")
		for _, d := range list {
			when := "a ticket for each thing to fix now"
			if !d.Kind.Ticket() {
				var parts []string
				if d.OnUrgent {
					parts = append(parts, "something to fix now")
				}
				if d.OnNew {
					parts = append(parts, "something new")
				}
				when = strings.Join(parts, ", ")
			}
			last := "never"
			if !d.LastSent.IsZero() {
				last = d.LastSent.Format("2 Jan 2006 15:04")
			}
			if d.LastError != "" {
				last += " (failed: " + d.LastError + ")"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.Kind.Label(), d.Host, when, last)
		}
		return tw.Flush()
	case "add":
		if len(words) != 1 {
			return errors.New(alertUsage)
		}
		secret, err := readSecret(in, *secretFile, *secretStdin)
		if err != nil {
			return err
		}
		d := notify.Destination{Name: strings.TrimSpace(words[0]), Kind: notify.Kind(strings.ToLower(*kind)), Address: strings.TrimSpace(*address),
			Project: strings.TrimSpace(*project), IssueType: strings.TrimSpace(*issueType), Table: strings.TrimSpace(*table), User: strings.TrimSpace(*user),
			OnUrgent: *onUrgent, OnNew: *onNew, By: terminalUser(), Added: time.Now().UTC()}
		if err := d.Check(secret); err != nil {
			return err
		}
		path, err := a.secretPath(d.Name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := fileguard.Replace(path, func(w io.Writer) error { _, err := io.WriteString(w, secret); return err }); err != nil {
			return err
		}
		d.SecretFile = path
		if err := a.store.Put(d); err != nil {
			return err
		}
		if err := terminalNote(home, "added a place for alerts", d.Name, "ok", d.Kind.Label()+" at "+d.Host); err != nil {
			return err
		}
		fmt.Fprintf(out, "Added %s (%s at %s). krino alert test %s checks that it works.\n", d.Name, d.Kind.Label(), d.Host, d.Name)
		return nil
	case "test":
		d, err := one()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		said, err := a.try(ctx, d, terminalUser(), "")
		if err != nil {
			_ = terminalNote(home, "tested a place for alerts", d.Name, "failed", err.Error())
			return fmt.Errorf("%s did not take it: %w", d.Kind.Label(), err)
		}
		_ = terminalNote(home, "tested a place for alerts", d.Name, "ok", "")
		fmt.Fprintln(out, said)
		return nil
	case "remove":
		d, err := one()
		if err != nil {
			return err
		}
		if err := a.remove(d); err != nil {
			return err
		}
		if err := terminalNote(home, "removed a place for alerts", d.Name, "ok", d.Kind.Label()); err != nil {
			return err
		}
		fmt.Fprintf(out, "Removed %s. Nothing more is sent there.\n", d.Name)
		return nil
	}
	return errors.New(alertUsage)
}

// readSecret takes a secret from a file only its owner can read, or from
// standard input. It is never an argument: arguments are seen by everyone
// on the machine.
func readSecret(in io.Reader, file string, stdin bool) (string, error) {
	switch {
	case file != "" && stdin:
		return "", errors.New("give --secret-file or --secret-stdin, not both")
	case file != "":
		path, err := filepath.Abs(file)
		if err != nil {
			return "", err
		}
		raw, err := privatefile.Read(path, 8192)
		if err != nil {
			return "", fmt.Errorf("%s must be a file that only you can read", file)
		}
		return strings.TrimSpace(string(raw)), nil
	case stdin:
		line, err := bufio.NewReader(io.LimitReader(in, 8193)).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		if len(line) > 8192 {
			return "", errors.New("that is too long to be a webhook address, a token or a password")
		}
		return strings.TrimSpace(line), nil
	}
	return "", errors.New("give the webhook address, token or password with --secret-file FILE or --secret-stdin")
}

// alertAfter tells the places alerts go about an assessment made at a
// terminal, and says on the terminal what it did.
func alertAfter(rep *plain.Report, target, kind string, log io.Writer) error {
	home, err := consoleHome("")
	if err != nil {
		return err
	}
	a := alerter{dir: home, store: &notify.Store{Path: filepath.Join(home, "alerts.json")}, sender: terminalSender()}
	list, err := a.store.List()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return errors.New("--alert: alerts go nowhere yet. krino alert add NAME --kind slack ... adds a place")
	}
	urgent := urgentIn(rep)
	if len(urgent) == 0 {
		fmt.Fprintln(log, "Nothing needs someone now, so nobody was told.")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	record := func(d notify.Destination, action, outcome, detail string) {
		if err := terminalNote(home, action, d.Name, outcome, detail); err != nil {
			fmt.Fprintf(log, "the record of who did what could not be written: %v\n", err)
		}
	}
	told, tickets, problems := a.tell(ctx, target, kind, "", urgent, nil, false, record)
	fmt.Fprintf(log, "Alerts: %s told, %s opened.\n", count(told, "place", "places"), count(tickets, "ticket", "tickets"))
	if len(problems) > 0 {
		return fmt.Errorf("--alert: %s", strings.Join(problems, "; "))
	}
	return nil
}
