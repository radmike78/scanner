package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/access"
)

// What the Administration page does that is not about a person, a role, a
// group or a provider, done from a terminal: the sign-in settings, the
// record of who did what, the scans that repeat, and what goes into the
// auditor papers. Each works on the file the console keeps.

const uiSettingsUsage = `usage: krino ui settings
       krino ui settings set [--idle-minutes N] [--session-hours N] [--min-password N]
                             [--wrong-tries N] [--sync-minutes N]

How people are signed out, the shortest password, how many wrong passwords
lock a name, and how often directory groups are checked again.`

func uiSettingsCmd(out io.Writer, args []string) error {
	verb := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, args = args[0], args[1:]
	}
	fl := flag.NewFlagSet("ui settings", flag.ContinueOnError)
	dir := fl.String("dir", "", "where the console keeps its accounts (default: ~/.local/state/krino/console)")
	idle := fl.Int("idle-minutes", 0, "sign out after this many minutes unused")
	session := fl.Int("session-hours", 0, "sign out after this many hours regardless")
	minPassword := fl.Int("min-password", 0, "shortest password for a Krino account")
	wrong := fl.Int("wrong-tries", 0, "wrong passwords before a name is locked for a while")
	sync := fl.Int("sync-minutes", 0, "check directory groups again every this many minutes")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New(uiSettingsUsage)
	}
	st, home, err := uiStore(*dir)
	if err != nil {
		return err
	}
	show := func(v access.Settings) error {
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Sign out after this many minutes unused\t%d\n", v.IdleMinutes)
		fmt.Fprintf(tw, "Sign out after this many hours regardless\t%d\n", v.SessionHours)
		fmt.Fprintf(tw, "Shortest password for a Krino account\t%d\n", v.MinPassword)
		fmt.Fprintf(tw, "Wrong passwords before a name is locked for a while\t%d\n", v.WrongTries)
		fmt.Fprintf(tw, "Check directory groups again every this many minutes\t%d\n", v.SyncMinutes)
		return tw.Flush()
	}
	switch verb {
	case "show":
		return show(st.Settings())
	case "set":
		v := st.Settings()
		changed := false
		fl.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "idle-minutes":
				v.IdleMinutes, changed = *idle, true
			case "session-hours":
				v.SessionHours, changed = *session, true
			case "min-password":
				v.MinPassword, changed = *minPassword, true
			case "wrong-tries":
				v.WrongTries, changed = *wrong, true
			case "sync-minutes":
				v.SyncMinutes, changed = *sync, true
			}
		})
		if !changed {
			return errors.New(uiSettingsUsage)
		}
		if err := st.SetSettings(v); err != nil {
			return err
		}
		now := st.Settings()
		if err := terminalNote(home, "changed the sign-in settings", "", "ok", fmt.Sprintf("signed out after %d minutes unused or %d hours; shortest password %d; locked after %d wrong passwords; directory groups checked every %d minutes",
			now.IdleMinutes, now.SessionHours, now.MinPassword, now.WrongTries, now.SyncMinutes)); err != nil {
			return err
		}
		fmt.Fprintln(out, "Saved. A console that is running uses them within a minute.")
		return show(now)
	}
	return errors.New(uiSettingsUsage)
}

const uiActivityUsage = `usage: krino ui activity [--last N] [--format text|csv|json]

Who did what, newest first: sign-ins, scans, fixes, downloads, and every
change to who may do what, from the console and from a terminal alike.`

func uiActivityCmd(out io.Writer, args []string) error {
	fl := flag.NewFlagSet("ui activity", flag.ContinueOnError)
	dir := fl.String("dir", "", "where the console keeps its record (default: ~/.local/state/krino/console)")
	last := fl.Int("last", 50, "how many to show")
	format := fl.String("format", "text", "text, csv or json")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 0 || *last < 1 {
		return errors.New(uiActivityUsage)
	}
	home, err := consoleHome(*dir)
	if err != nil {
		return err
	}
	events, err := (&access.Activity{Path: filepath.Join(home, uiActivityFile)}).Recent(min(*last, 20000))
	if err != nil {
		return err
	}
	switch *format {
	case "json":
		if events == nil {
			events = []access.Event{}
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(events)
	case "csv":
		c := csv.NewWriter(out)
		_ = c.Write([]string{"time", "who", "role", "action", "target", "outcome", "detail", "from"})
		for _, e := range events {
			_ = c.Write(cells(e.Time.Format(time.RFC3339), e.Who, e.Role, e.Action, e.Target, e.Outcome, e.Detail, e.From))
		}
		c.Flush()
		return c.Error()
	case "text":
		if len(events) == 0 {
			fmt.Fprintln(out, "Nothing has been recorded yet.")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "WHEN\tWHO\tWHAT\tOUTCOME")
		for _, e := range events {
			what := e.Action
			if e.Target != "" {
				what += ": " + e.Target
			}
			if e.Detail != "" {
				what += " (" + e.Detail + ")"
			}
			who := e.Who
			if who == "" {
				who = "nobody signed in"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Time.Local().Format("2 Jan 2006 15:04"), who, strings.Join(strings.Fields(what), " "), e.Outcome)
		}
		return tw.Flush()
	}
	return errors.New(uiActivityUsage)
}

const uiRepeatUsage = `usage: krino ui repeat add (IMAGE | --cluster NAME | --registry NAME) [--every day|week]
                           [--platform OS/ARCH] [--mission low|medium|high]
                           [--max-images N] [--skip-namespace NAME]...
       krino ui repeat list
       krino ui repeat remove ID

A scan that runs again by itself, every day or every week, and tells the
places alerts go only when it finds something new. The console runs them:
they run while krino ui is running, and a console already running picks a
new one up within a minute.

Without a console, schedule the scan yourself, for example with cron:
  krino assess IMAGE --alert`

func uiRepeatCmd(out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New(uiRepeatUsage)
	}
	verb := args[0]
	fl := flag.NewFlagSet("ui repeat", flag.ContinueOnError)
	dir := fl.String("dir", "", "where the console keeps its lists (default: ~/.local/state/krino/console)")
	file := fl.String("file", "", "integrations file")
	cluster := fl.String("cluster", "", "a connected cluster (krino integrate list)")
	registry := fl.String("registry", "", "a connected registry")
	every := fl.String("every", "day", "day or week")
	opts := &scanOptions{}
	fl.StringVar(&opts.Platform, "platform", "", "the build to scan of an image made for several kinds of machine, for example linux/arm64")
	fl.StringVar(&opts.Matters, "mission", "", "how much what is scanned matters to the organisation when nothing says: low, medium or high")
	fl.IntVar(&opts.MaxImages, "max-images", 0, "with --cluster or --registry, scan at most this many images")
	var skip multiFlag
	fl.Var(&skip, "skip-namespace", "with --cluster, leave out images that only run in this namespace (repeatable)")
	words, rest := leading(args[1:])
	if err := fl.Parse(rest); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New(uiRepeatUsage)
	}
	home, err := consoleHome(*dir)
	if err != nil {
		return err
	}
	repeats := loadRepeats(filepath.Join(home, "repeats.json"))
	repeats.mu.Lock()
	defer repeats.mu.Unlock()
	switch verb {
	case "list":
		if len(words) != 0 {
			return errors.New(uiRepeatUsage)
		}
		if len(repeats.list) == 0 {
			fmt.Fprintln(out, "No scan repeats.")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tWHAT\tEVERY\tSET UP BY\tNEXT")
		for _, rp := range repeats.list {
			next := rp.Next.Local().Format("2 Jan 2006 15:04")
			if rp.Stopped != "" {
				next = "stopped: " + rp.Stopped
			}
			fmt.Fprintf(tw, "%s\t%s %s\t%s\t%s\t%s\n", rp.ID, rp.Kind, rp.Target, rp.Every, rp.By, next)
		}
		return tw.Flush()
	case "add":
		kind, target := "image", ""
		switch {
		case *cluster != "" && *registry == "" && len(words) == 0:
			kind, target = "cluster", *cluster
		case *registry != "" && *cluster == "" && len(words) == 0:
			kind, target = "registry", *registry
		case *cluster == "" && *registry == "" && len(words) == 1:
			target = words[0]
		default:
			return errors.New(uiRepeatUsage)
		}
		if *every != "day" && *every != "week" {
			return errors.New("a scan repeats every day or every week")
		}
		if _, err := scanTarget(kind, target, *file, false); err != nil {
			return err
		}
		opts.SkipNamespaces = skip
		if err := opts.tidy(kind); err != nil {
			return err
		}
		now := time.Now().UTC()
		rp, err := newRepeat(kind, target, *every, terminalUser(), now)
		if err != nil {
			return err
		}
		rp.Options = opts.kept()
		// The first check is as soon as the console sees it. The ones
		// after it are compared with it.
		rp.Terminal, rp.Next = true, now
		if err := repeats.add(rp); err != nil {
			return err
		}
		if err := terminalNote(home, "set a scan to repeat", kind+" "+rp.Target, "ok", "every "+rp.Every); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s %s is scanned again every %s, while krino ui is running. It is %s; krino ui repeat remove %s stops it.\n", upperInitial(kind), rp.Target, rp.Every, rp.ID, rp.ID)
		return nil
	case "remove":
		if len(words) != 1 || !uiID.MatchString(words[0]) {
			return errors.New(uiRepeatUsage)
		}
		for i, rp := range repeats.list {
			if rp.ID != words[0] {
				continue
			}
			repeats.list = append(repeats.list[:i:i], repeats.list[i+1:]...)
			if err := repeats.save(); err != nil {
				return err
			}
			if err := terminalNote(home, "stopped a repeating scan", rp.Kind+" "+rp.Target, "ok", ""); err != nil {
				return err
			}
			fmt.Fprintf(out, "%s %s is no longer scanned again.\n", upperInitial(rp.Kind), rp.Target)
			return nil
		}
		return fmt.Errorf("no repeating scan is called %s. krino ui repeat list shows them", words[0])
	}
	return errors.New(uiRepeatUsage)
}

const uiPapersUsage = `usage: krino ui papers
       krino ui papers set [--fedramp-class b|c|d|none] [--fedramp-package-uri URL]
                           [--product NAME] [--product-version VERSION]
       krino ui papers evaluations FILE
       krino ui papers evaluations --remove
       krino ui papers aware CVE-ID WHEN
       krino ui papers aware CVE-ID --remove

What only you know, for the auditor papers: your FedRAMP class, where your
package is published, what your product is called, and your own
evaluation of each vulnerability, as a filled-in copy of
evaluations-to-fill-in.json from a pack. And, for the European notices,
when you became aware that a vulnerability in your product is being
exploited, as 2026-12-20T09:30:00Z: their deadlines count from then. The
console's papers use them, and so does krino evidence unless told
otherwise.`

func uiPapersCmd(out io.Writer, args []string) error {
	verb := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, args = args[0], args[1:]
	}
	fl := flag.NewFlagSet("ui papers", flag.ContinueOnError)
	dir := fl.String("dir", "", "where the console keeps its settings (default: ~/.local/state/krino/console)")
	class := fl.String("fedramp-class", "", "b, c or d; none to clear it")
	uri := fl.String("fedramp-package-uri", "", "the address of your FedRAMP Certification Package Overview")
	product := fl.String("product", "", "the name your product is sold under")
	version := fl.String("product-version", "", "the affected version of that product")
	remove := fl.Bool("remove", false, "with evaluations: remove the ones that are kept; with aware: forget that vulnerability's time")
	words, rest := leading(args)
	if err := fl.Parse(rest); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New(uiPapersUsage)
	}
	home, err := consoleHome(*dir)
	if err != nil {
		return err
	}
	about, err := readPapersAbout(home)
	if err != nil {
		return err
	}
	show := func(a papersAbout) error {
		or := func(v, none string) string {
			if v == "" {
				return none
			}
			return v
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "FedRAMP class\t%s\n", or(strings.ToUpper(a.Class), "not set: nothing is measured against a timeframe"))
		fmt.Fprintf(tw, "Address of your FedRAMP package overview\t%s\n", or(a.PackageURI, "not set"))
		fmt.Fprintf(tw, "Product name, for the European drafts\t%s\n", or(a.Product, "the image's name"))
		fmt.Fprintf(tw, "Product version\t%s\n", or(a.ProductVersion, "not set"))
		evals := "none on file"
		if n := len(a.Evaluations); n > 0 {
			evals = fmt.Sprintf("%s on file, brought in %s by %s", count(n, "evaluation", "evaluations"), a.EvaluationsAt.Local().Format("2 Jan 2006"), or(a.EvaluationsBy, "someone"))
		}
		fmt.Fprintf(tw, "Your evaluations\t%s\n", evals)
		ids := make([]string, 0, len(a.Aware))
		for id := range a.Aware {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for i, id := range ids {
			label := ""
			if i == 0 {
				label = "Became aware of exploitation"
			}
			fmt.Fprintf(tw, "%s\t%s on %s\n", label, id, a.Aware[id].UTC().Format("2 Jan 2006 15:04 UTC"))
		}
		if len(ids) == 0 {
			fmt.Fprintf(tw, "Became aware of exploitation\tnothing recorded\n")
		}
		return tw.Flush()
	}
	switch verb {
	case "show":
		if len(words) != 0 {
			return errors.New(uiPapersUsage)
		}
		return show(about)
	case "set":
		if len(words) != 0 {
			return errors.New(uiPapersUsage)
		}
		changed := false
		fl.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "fedramp-class":
				about.Class, changed = *class, true
				if strings.EqualFold(*class, "none") {
					about.Class = ""
				}
			case "fedramp-package-uri":
				about.PackageURI, changed = *uri, true
			case "product":
				about.Product, changed = *product, true
			case "product-version":
				about.ProductVersion, changed = *version, true
			}
		})
		if !changed {
			return errors.New(uiPapersUsage)
		}
		if problem := about.tidy(); problem != "" {
			return errors.New(strings.TrimSuffix(problem, "."))
		}
		if err := savePapersAbout(home, about); err != nil {
			return err
		}
		if err := terminalNote(home, "changed the settings for auditor papers", "", "ok", classSaid(about.Class)); err != nil {
			return err
		}
		fmt.Fprintln(out, "Saved. The next papers use it.")
		return show(about)
	case "aware":
		now := time.Now().UTC()
		var at time.Time
		action := "recorded when exploitation became known"
		switch {
		case *remove && len(words) == 1:
			action = "removed when exploitation became known"
		case !*remove && len(words) == 2:
			if at, err = parseWhen(words[1]); err != nil {
				return err
			}
		default:
			return errors.New(uiPapersUsage)
		}
		id := strings.ToUpper(strings.TrimSpace(words[0]))
		if problem := about.setAware(id, at, now); problem != "" {
			return errors.New(strings.TrimSuffix(problem, "."))
		}
		if err := savePapersAbout(home, about); err != nil {
			return err
		}
		detail := ""
		if !at.IsZero() {
			detail = at.UTC().Format(time.RFC3339)
		}
		if err := terminalNote(home, action, id, "ok", detail); err != nil {
			return err
		}
		return show(about)
	case "evaluations":
		now := time.Now().UTC()
		switch {
		case *remove && len(words) == 0:
			about.setEvaluations(nil, "", now)
		case !*remove && len(words) == 1:
			raw, err := fileguard.Read(words[0], maxEvaluations, false)
			if err != nil {
				return fmt.Errorf("%s could not be read: %w", words[0], err)
			}
			evals, err := readEvaluations(raw, now)
			if err != nil {
				return err
			}
			if len(evals) == 0 {
				return errors.New("no line of that file is filled in")
			}
			about.setEvaluations(evals, terminalUser(), now)
		default:
			return errors.New(uiPapersUsage)
		}
		if err := savePapersAbout(home, about); err != nil {
			return err
		}
		if err := terminalNote(home, "uploaded evaluations for auditor papers", "", "ok", count(len(about.Evaluations), "evaluation", "evaluations")); err != nil {
			return err
		}
		return show(about)
	}
	return errors.New(uiPapersUsage)
}

const uiScansUsage = `usage: krino ui scans [--format text|csv|json]

The scans the console keeps, newest first, and where each one's files are.
The file bundle.json in a scan's directory is what krino report, krino bom,
krino evidence and krino fix-libraries read with --bundle, so anything
that can be downloaded from a scan in the console can be made from here.`

// uiScansCmd lists the scans the console keeps.
func uiScansCmd(out io.Writer, args []string) error {
	fl := flag.NewFlagSet("ui scans", flag.ContinueOnError)
	dir := fl.String("dir", "", "where the console keeps its scans (default: ~/.local/state/krino/console)")
	format := fl.String("format", "text", "text, csv or json")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New(uiScansUsage)
	}
	home, err := consoleHome(*dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		return err
	}
	type kept struct {
		uiScan
		Directory string `json:"directory"`
	}
	scans := []kept{}
	for _, e := range entries {
		if !e.IsDir() || !uiID.MatchString(e.Name()) {
			continue
		}
		data, err := fileguard.Read(filepath.Join(home, e.Name(), "scan.json"), 4<<20, false)
		if err != nil {
			continue
		}
		var sc uiScan
		if json.Unmarshal(data, &sc) != nil || sc.ID != e.Name() {
			continue
		}
		scans = append(scans, kept{sc, filepath.Join(home, sc.ID)})
	}
	sort.Slice(scans, func(i, j int) bool { return scans[i].Queued.After(scans[j].Queued) })
	said := func(sc uiScan) string {
		if sc.State != "done" {
			return "not scanned: " + sc.Error
		}
		return sc.Headline
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(scans)
	case "csv":
		c := csv.NewWriter(out)
		_ = c.Write([]string{"id", "kind", "target", "asked_for_by", "finished", "state", "found", "to_fix_now", "directory"})
		for _, sc := range scans {
			_ = c.Write(cells(sc.ID, sc.Kind, sc.Target, sc.By, sc.Finished.Format(time.RFC3339), sc.State, said(sc.uiScan), strconv.Itoa(sc.FixNow), sc.Directory))
		}
		c.Flush()
		return c.Error()
	case "text":
		if len(scans) == 0 {
			fmt.Fprintln(out, "The console keeps no scans yet.")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tWHAT\tWHEN\tFOUND")
		for _, sc := range scans {
			fmt.Fprintf(tw, "%s\t%s %s\t%s\t%s\n", sc.ID, sc.Kind, sc.Target, sc.Finished.Local().Format("2 Jan 2006 15:04"), said(sc.uiScan))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintf(out, "\nEach scan's files are in %s. For example:\n  krino report --bundle %s --format xlsx\n",
			filepath.Join(home, "ID"), filepath.Join(home, scans[0].ID, "bundle.json"))
		return nil
	}
	return errors.New(uiScansUsage)
}
