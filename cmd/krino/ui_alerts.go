package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/access"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/notify"
)

// This file is how the console reaches people where they already work:
// alerts in a chat channel, tickets in a ticket system, and scans that run
// again by themselves and speak up only when something has changed.
//
// What leaves the machine is short and is what the first lines of a report
// say: what was scanned, how many things need someone now, and the first
// few of them by name. It goes only where someone allowed to manage
// integrations has pointed it.

// uiUrgent is one thing a scan found that needs someone now.
type uiUrgent struct {
	// key is the same for the same thing in the same software each time
	// it is found, whatever build of the image it was found in.
	key  string
	line string
	// fix is set when the thing is a fix from the plan. Otherwise where
	// and do say where it was found and what to do about it.
	fix       *plain.Fix
	where, do string
}

// repoOf takes the tag and the digest off an image's name. A rebuilt image
// is the same software with the same thing wrong with it.
func repoOf(target string) string {
	if i := strings.Index(target, "@"); i >= 0 {
		target = target[:i]
	}
	if i := strings.LastIndex(target, ":"); i > strings.LastIndex(target, "/") {
		target = target[:i]
	}
	return target
}

// urgentIn lists what a report says needs someone now: the fixes marked
// fix now, credentials whose form leaves no doubt, signs of harm, and model
// files that would run commands.
func urgentIn(rep *plain.Report) []uiUrgent {
	var out []uiUrgent
	for i := range rep.Fixes {
		f := &rep.Fixes[i]
		if f.Bucket != plain.FixNow {
			continue
		}
		line := f.Title
		if f.Closes > 0 && !f.NoFix {
			line += fmt.Sprintf(" (closes %d", f.Closes)
			if !f.Due.IsZero() {
				line += ", due " + f.Due.UTC().Format("2 Jan 2006")
			}
			line += ")"
		}
		out = append(out, uiUrgent{key: "fix|" + repoOf(f.Target) + "|" + f.Title, line: line, fix: f})
	}
	for _, l := range rep.Left {
		for _, h := range l.Harm {
			out = append(out, uiUrgent{key: "harm|" + repoOf(l.Target) + "|" + h.What + "|" + h.Where, line: "Look now: " + h.What + " in " + h.Where, where: l.Target, do: h.Do})
		}
		for _, c := range l.Credentials {
			if c.Sure {
				out = append(out, uiUrgent{key: "credential|" + repoOf(l.Target) + "|" + c.What + "|" + c.Where, line: "Replace " + c.What + " found in " + c.Where, where: l.Target, do: c.Do})
			}
		}
	}
	for _, w := range rep.AI {
		if n := w.RunsCommands + w.Changed; n > 0 {
			out = append(out, uiUrgent{key: "model|" + repoOf(w.Target), line: fmt.Sprintf("%d AI model file(s) in %s would run commands when loaded, or differ from what was signed", n, repoOf(w.Target)),
				where: w.Target, do: "Do not load the file. Find out where it came from, and rebuild the image without it. The AI workloads tab of the report names each file."})
		}
	}
	return out
}

// --- repeating scans ---

// uiRepeat is a scan that runs again by itself.
type uiRepeat struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	// Every is "day" or "week".
	Every string `json:"every"`
	// Options are what was chosen under "More options", for every run.
	Options *scanOptions `json:"options,omitempty"`
	// By is who asked for it. It runs for as long as they could still
	// start such a scan themselves.
	By       string    `json:"by"`
	Account  string    `json:"account,omitempty"`
	Provider string    `json:"provider,omitempty"`
	Groups   []string  `json:"groups,omitempty"`
	Email    string    `json:"email,omitempty"`
	Added    time.Time `json:"added"`
	Next     time.Time `json:"next"`
	// Checked is set once a check has finished, and Seen is what that
	// check found, so the next one can say what is new.
	Checked bool     `json:"checked,omitempty"`
	Seen    []string `json:"seen,omitempty"`
	// Stopped says why it no longer runs, when it does not.
	Stopped string `json:"stopped,omitempty"`
	// Terminal is set when it was set up with krino ui repeat, by whoever
	// runs the console on this machine. Nobody's role is behind it.
	Terminal bool `json:"terminal,omitempty"`
}

const (
	uiRepeatMax = 50
	// uiSeenMax bounds what is remembered of one check.
	uiSeenMax = 2000
)

func (r uiRepeat) interval() time.Duration {
	if r.Every == "week" {
		return 7 * 24 * time.Hour
	}
	return 24 * time.Hour
}

// uiRepeats holds the repeating scans and keeps them in a file. The file
// can also be changed from a terminal (krino ui repeat) while the console
// runs, so it is read again whenever it has changed.
type uiRepeats struct {
	path string
	mu   sync.Mutex
	list []uiRepeat
	// read is the file's time and size when it was last read or written.
	read [2]int64
}

func loadRepeats(path string) *uiRepeats {
	r := &uiRepeats{path: path}
	r.refresh()
	return r
}

func (r *uiRepeats) stamp() [2]int64 {
	info, err := os.Stat(r.path)
	if err != nil {
		return [2]int64{}
	}
	return [2]int64{info.ModTime().UnixNano(), info.Size()}
}

// refresh reads the file again if it has changed. Called with the lock
// held, or before anyone else can see r.
func (r *uiRepeats) refresh() {
	now := r.stamp()
	if now == r.read {
		return
	}
	var list []uiRepeat
	if data, err := fileguard.Read(r.path, 8<<20, true); err == nil {
		_ = json.Unmarshal(data, &list)
	}
	r.list, r.read = list, now
}

// save is called with the lock held.
func (r *uiRepeats) save() error {
	data, err := json.MarshalIndent(r.list, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	err = fileguard.Replace(r.path, func(w io.Writer) error { _, err := w.Write(data); return err })
	r.read = r.stamp()
	return err
}

// add keeps a new repeating scan, unless the same thing already repeats
// or there are too many. Called with the lock held.
func (r *uiRepeats) add(rp uiRepeat) error {
	for _, have := range r.list {
		if have.Kind == rp.Kind && have.Target == rp.Target && have.Stopped == "" {
			return errors.New("that is already scanned again every " + have.Every)
		}
	}
	if len(r.list) >= uiRepeatMax {
		return errors.New("there are already as many repeating scans as Krino keeps. Stop one first")
	}
	r.list = append(r.list, rp)
	if err := r.save(); err != nil {
		r.list = r.list[:len(r.list)-1]
		return errSaving
	}
	return nil
}

var errSaving = errors.New("Krino could not keep that")

// newRepeat makes a repeating scan with a name of its own.
func newRepeat(kind, target, every, by string, now time.Time) (uiRepeat, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return uiRepeat{}, err
	}
	rp := uiRepeat{ID: hex.EncodeToString(raw), Kind: kind, Target: strings.TrimSpace(target), Every: every, By: by, Added: now}
	rp.Next = now.Add(rp.interval())
	return rp, nil
}

func (s *uiServer) listRepeats(w http.ResponseWriter, r *http.Request) {
	sess := who(r)
	type view struct {
		uiRepeat
		Groups []string `json:"groups,omitempty"`
		Email  string   `json:"email,omitempty"`
		Seen   []string `json:"seen,omitempty"`
		// CanStop says whether this reader may stop it.
		CanStop bool `json:"can_stop"`
	}
	out := []view{}
	s.repeats.mu.Lock()
	s.repeats.refresh()
	for _, rp := range s.repeats.list {
		v := view{uiRepeat: rp, CanStop: rp.By == sess.Name || sess.Can(access.CancelScans)}
		v.uiRepeat.Groups, v.uiRepeat.Email, v.uiRepeat.Seen, v.uiRepeat.Account, v.uiRepeat.Provider = nil, "", nil, "", ""
		out = append(out, v)
	}
	s.repeats.mu.Unlock()
	s.reply(w, http.StatusOK, map[string]any{"repeats": out})
}

func (s *uiServer) addRepeat(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind    string       `json:"kind"`
		Target  string       `json:"target"`
		Every   string       `json:"every"`
		Options *scanOptions `json:"options"`
	}
	if !s.read(w, r, &in) {
		return
	}
	sess := who(r)
	need := access.Scan
	if in.Kind != "image" {
		need = access.ScanConnected
	}
	if !sess.Can(need) {
		s.deny(w, r, need)
		return
	}
	if in.Every != "day" && in.Every != "week" {
		s.refuse(w, http.StatusBadRequest, "A scan repeats every day or every week.")
		return
	}
	if _, err := s.target(in.Kind, in.Target); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	if err := in.Options.tidy(in.Kind); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	rp, err := newRepeat(in.Kind, in.Target, in.Every, sess.Name, time.Now().UTC())
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not set that up.")
		return
	}
	rp.Options = in.Options.kept()
	if sess.Source == "provider" {
		rp.Provider, rp.Groups, rp.Email = sess.Provider, sess.Groups, sess.Email
	} else {
		rp.Account = sess.Name
	}

	s.repeats.mu.Lock()
	s.repeats.refresh()
	err = s.repeats.add(rp)
	s.repeats.mu.Unlock()
	if err != nil {
		status := http.StatusConflict
		if errors.Is(err, errSaving) {
			status = http.StatusInternalServerError
		}
		s.refuse(w, status, upperInitial(err.Error())+".")
		return
	}
	s.note(r, "set a scan to repeat", in.Kind+" "+rp.Target, "ok", "every "+rp.Every)
	// The first check is now. The ones after it are compared with it.
	out := map[string]string{"repeat": rp.ID}
	if sc, err := s.enqueue(rp.Kind, rp.Target, sess.Name, rp.ID, rp.Options); err == nil {
		out["id"] = sc.ID
	}
	s.reply(w, http.StatusAccepted, out)
}

func (s *uiServer) removeRepeat(w http.ResponseWriter, r *http.Request) {
	id, sess := r.PathValue("id"), who(r)
	if !uiID.MatchString(id) {
		s.refuse(w, http.StatusNotFound, "That repeating scan is not here.")
		return
	}
	s.repeats.mu.Lock()
	s.repeats.refresh()
	at := -1
	for i, rp := range s.repeats.list {
		if rp.ID == id {
			at = i
		}
	}
	if at < 0 {
		s.repeats.mu.Unlock()
		s.refuse(w, http.StatusNotFound, "That repeating scan is not here.")
		return
	}
	rp := s.repeats.list[at]
	// People stop what they set up. Stopping somebody else's is the same
	// permission as cancelling somebody else's scan.
	if rp.By != sess.Name && !sess.Can(access.CancelScans) {
		s.repeats.mu.Unlock()
		s.note(r, "stopped a repeating scan", rp.Kind+" "+rp.Target, "refused", "set up by someone else")
		s.refuse(w, http.StatusForbidden, "That was set up by someone else, and you are not allowed to cancel other people's scans.")
		return
	}
	s.repeats.list = append(s.repeats.list[:at:at], s.repeats.list[at+1:]...)
	err := s.repeats.save()
	s.repeats.mu.Unlock()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not keep that.")
		return
	}
	s.note(r, "stopped a repeating scan", rp.Kind+" "+rp.Target, "ok", "")
	s.reply(w, http.StatusOK, map[string]string{"state": "stopped"})
}

// mayStill reports whether whoever set a repeating scan up could start it
// themselves now. A scan does not go on running for someone who has left
// or whose role has changed.
func (s *uiServer) mayStill(rp uiRepeat) bool {
	// Set up at a terminal by whoever runs the console: the scans run as
	// that person in any case.
	if !s.shared || rp.Terminal {
		return true
	}
	need := access.Scan
	if rp.Kind != "image" {
		need = access.ScanConnected
	}
	grant, _, ok := s.acc.GrantFor(access.Who{Account: rp.Account, Provider: rp.Provider, Groups: rp.Groups, Email: rp.Email})
	return ok && grant.Allowed[need]
}

// keepRepeating starts each repeating scan when it is due.
func (s *uiServer) keepRepeating(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.startDue(now.UTC())
			// The sign-in settings can be changed from a terminal too.
			s.applySettings()
		}
	}
}

// startDue starts the repeating scans whose time has come.
func (s *uiServer) startDue(now time.Time) {
	s.repeats.mu.Lock()
	defer s.repeats.mu.Unlock()
	s.repeats.refresh()
	changed := false
	for i := range s.repeats.list {
		rp := &s.repeats.list[i]
		if rp.Stopped != "" || now.Before(rp.Next) {
			continue
		}
		event := access.Event{Who: rp.By, Role: "repeating scan", Action: "started a scan", Target: rp.Kind + " " + rp.Target, Outcome: "ok", Detail: "repeats every " + rp.Every}
		if _, err := s.target(rp.Kind, rp.Target); err != nil {
			// The cluster or registry it scanned has been removed.
			rp.Stopped, changed = "What it scanned is no longer connected.", true
			event.Outcome, event.Detail = "refused", rp.Stopped
		} else if !s.mayStill(*rp) {
			rp.Stopped, changed = rp.By+" may no longer start this scan.", true
			event.Outcome, event.Detail = "refused", rp.Stopped
		} else if _, err := s.enqueue(rp.Kind, rp.Target, rp.By, rp.ID, rp.Options); err != nil {
			continue // the queue is full: try again at the next tick
		} else {
			// From now, not from when it was due: a console that was
			// stopped for a week does not owe seven scans.
			rp.Next, changed = now.Add(rp.interval()), true
		}
		if err := s.activity.Record(event); err != nil {
			fmt.Fprintf(s.log, "the record of who did what could not be written: %v\n", err)
		}
	}
	if changed {
		_ = s.repeats.save()
	}
}

// compare works out which of the urgent things a scan found are new since
// the last check of the same repeating scan, and remembers this check for
// the next. The first check has nothing to be compared with.
func (s *uiServer) compare(sc *uiScan, urgent []uiUrgent) (fresh []uiUrgent, compared bool) {
	if sc.Repeat == "" {
		return nil, false
	}
	s.repeats.mu.Lock()
	defer s.repeats.mu.Unlock()
	s.repeats.refresh()
	for i := range s.repeats.list {
		rp := &s.repeats.list[i]
		if rp.ID != sc.Repeat {
			continue
		}
		seen := map[string]bool{}
		for _, k := range rp.Seen {
			seen[k] = true
		}
		compared = rp.Checked
		rp.Seen = rp.Seen[:0]
		for _, u := range urgent {
			if compared && !seen[u.key] {
				fresh = append(fresh, u)
			}
			if len(rp.Seen) < uiSeenMax {
				rp.Seen = append(rp.Seen, u.key)
			}
		}
		rp.Checked = true
		_ = s.repeats.save()
		return fresh, compared
	}
	return nil, false
}

// --- alerts and tickets ---

var uiAlertName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// uiTicketsAtOnce bounds how many tickets one scan may open. A scan that
// finds a hundred things to fix now has one problem, and a hundred tickets
// would bury it.
const uiTicketsAtOnce = 10

func (s *uiServer) listAlerts(w http.ResponseWriter, r *http.Request) {
	list, err := s.alerts.List()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not read where alerts go.")
		return
	}
	type view struct {
		notify.Destination
		SecretFile string          `json:"secret_file,omitempty"`
		Label      string          `json:"label"`
		Ticket     bool            `json:"ticket"`
		Tickets    []notify.Opened `json:"tickets,omitempty"`
	}
	out := []view{}
	for _, d := range list {
		v := view{Destination: d, Label: d.Kind.Label(), Ticket: d.Kind.Ticket()}
		v.Destination.SecretFile = ""
		if t := s.alerts.Tickets(d.Name); len(t) > 0 {
			v.Tickets = t[:min(len(t), 5)]
		}
		out = append(out, v)
	}
	s.reply(w, http.StatusOK, map[string]any{"alerts": out})
}

func (s *uiServer) addAlert(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		Address   string `json:"address"`
		Project   string `json:"project"`
		IssueType string `json:"issue_type"`
		Table     string `json:"table"`
		User      string `json:"user"`
		Secret    string `json:"secret"`
		OnUrgent  bool   `json:"on_urgent"`
		OnNew     bool   `json:"on_new"`
	}
	if !s.read(w, r, &in) {
		return
	}
	d := notify.Destination{Name: strings.TrimSpace(in.Name), Kind: notify.Kind(in.Kind), Address: strings.TrimSpace(in.Address), Project: strings.TrimSpace(in.Project),
		IssueType: strings.TrimSpace(in.IssueType), Table: strings.TrimSpace(in.Table), User: strings.TrimSpace(in.User), OnUrgent: in.OnUrgent, OnNew: in.OnNew,
		By: who(r).Name, Added: time.Now().UTC()}
	secret := strings.TrimSpace(in.Secret)
	if err := d.Check(secret); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	path, err := s.keep("alert-"+d.Name, secret)
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not keep that.")
		return
	}
	d.SecretFile = path
	if err := s.alerts.Put(d); err != nil {
		s.refuse(w, http.StatusConflict, upperInitial(err.Error())+".")
		return
	}
	s.note(r, "added a place for alerts", d.Name, "ok", d.Kind.Label()+" at "+d.Host)
	s.reply(w, http.StatusOK, map[string]string{"name": d.Name})
}

// alerter is what it takes to tell people about a scan: where alerts go,
// where their addresses and passwords are kept, and something to send
// with. The console has one, and so does krino assess --alert, so that
// both tell the same places the same way.
type alerter struct {
	dir    string
	store  *notify.Store
	sender *notify.Sender
}

func (s *uiServer) alerter() alerter { return alerter{s.opt.dir, s.alerts, s.sender} }

// secretPath is where a destination's webhook address, token or password
// is kept.
func (a alerter) secretPath(name string) (string, error) {
	return filepath.Abs(filepath.Join(a.dir, "secrets", "alert-"+name))
}

// secretOf reads a destination's secret. The file has to be the one kept
// for it, whatever the alerts file says.
func (a alerter) secretOf(d notify.Destination) (string, error) {
	want, err := a.secretPath(d.Name)
	if err != nil || d.SecretFile != want || !uiAlertName.MatchString(d.Name) {
		return "", errors.New("its address or password is not where Krino keeps them")
	}
	data, err := fileguard.Read(want, 8192, true)
	if err != nil {
		return "", errors.New("its address or password could not be read")
	}
	return strings.TrimSpace(string(data)), nil
}

func (s *uiServer) secretOf(d notify.Destination) (string, error) { return s.alerter().secretOf(d) }

// find returns the destination of that name.
func (a alerter) find(name string) (notify.Destination, bool) {
	list, err := a.store.List()
	if err != nil || !uiAlertName.MatchString(name) {
		return notify.Destination{}, false
	}
	for _, d := range list {
		if d.Name == name {
			return d, true
		}
	}
	return notify.Destination{}, false
}

// try sends a test message, or opens a test ticket, and says what happened.
func (a alerter) try(ctx context.Context, d notify.Destination, by, link string) (string, error) {
	secret, err := a.secretOf(d)
	if err != nil {
		return "", err
	}
	said := "A message arrived."
	if d.Kind.Ticket() {
		var ref string
		ref, _, err = a.sender.Open(ctx, d, secret, notify.Item{Title: "Krino test ticket. It is safe to close",
			Body: "This ticket was opened from Krino by " + by + " to check that tickets can be opened. Nothing needs doing. Close it."})
		said = "Ticket " + ref + " was opened. Close it when you have seen it."
	} else {
		err = a.sender.Send(ctx, d, secret, notify.Message{Title: "Krino: this is a test",
			Lines: []string{"Alerts from Krino will arrive here.", "Sent by " + by + "."}, Link: link})
	}
	problem := ""
	if err != nil {
		problem = upperInitial(err.Error()) + "."
	}
	a.store.Sent(d.Name, time.Now().UTC(), problem)
	return said, err
}

// remove forgets a destination and what was kept for it.
func (a alerter) remove(d notify.Destination) error {
	if _, err := a.store.Remove(d.Name); err != nil {
		return err
	}
	if want, err := a.secretPath(d.Name); err == nil && d.SecretFile == want {
		_ = os.Remove(want)
	}
	return nil
}

// alertMessage is what is said about a scan. A repeating scan speaks of
// what is new. Saying the same thing every morning is how alerts come to
// be ignored.
func alertMessage(target, link string, urgent, fresh []uiUrgent, compared bool) (said []uiUrgent, msg notify.Message) {
	said, title := urgent, fmt.Sprintf("%s: %s now", target, count(len(urgent), "thing needs", "things need")+" someone")
	if compared {
		said, title = fresh, fmt.Sprintf("%s: %s since the last check", target, count(len(fresh), "new thing needs someone", "new things need someone"))
	}
	msg = notify.Message{Title: "Krino: " + title, Link: link}
	for i, u := range said {
		if i == 5 {
			msg.Lines = append(msg.Lines, fmt.Sprintf("and %d more in the report", len(said)-5))
			break
		}
		msg.Lines = append(msg.Lines, u.line)
	}
	return said, msg
}

// tell sends to every place alerts go, and opens the tickets that are not
// open yet. It returns how many places were told and how many tickets
// were opened.
func (a alerter) tell(ctx context.Context, target, kind, link string, urgent, fresh []uiUrgent, compared bool, record func(notify.Destination, string, string, string)) (told, tickets int, problems []string) {
	list, err := a.store.List()
	if err != nil || len(list) == 0 || len(urgent) == 0 {
		return 0, 0, nil
	}
	said, msg := alertMessage(target, link, urgent, fresh, compared)
	for _, d := range list {
		secret, err := a.secretOf(d)
		if err != nil {
			a.store.Sent(d.Name, time.Now().UTC(), upperInitial(err.Error())+".")
			problems = append(problems, d.Name+": "+err.Error())
			continue
		}
		if d.Kind.Ticket() {
			n, problem := a.openTickets(ctx, d, secret, urgent, kind, link, record)
			tickets += n
			if problem != "" {
				problems = append(problems, d.Name+": "+problem)
			}
			continue
		}
		if len(said) == 0 || compared && !d.OnNew || !compared && !d.OnUrgent {
			continue
		}
		problem := ""
		if err := a.sender.Send(ctx, d, secret, msg); err != nil {
			problem = upperInitial(err.Error()) + "."
			problems = append(problems, d.Name+": "+err.Error())
			record(d, "sent an alert", "failed", err.Error())
		} else {
			told++
			record(d, "sent an alert", "ok", target)
		}
		a.store.Sent(d.Name, time.Now().UTC(), problem)
	}
	return told, tickets, problems
}

func (s *uiServer) findAlert(name string) (notify.Destination, bool) { return s.alerter().find(name) }

func (s *uiServer) testAlert(w http.ResponseWriter, r *http.Request) {
	d, ok := s.findAlert(r.PathValue("name"))
	if !ok {
		s.refuse(w, http.StatusNotFound, "That is not one of the places alerts go.")
		return
	}
	if _, err := s.secretOf(d); err != nil {
		s.refuse(w, http.StatusConflict, upperInitial(err.Error())+".")
		return
	}
	said, err := s.alerter().try(r.Context(), d, who(r).Name, s.base+"/")
	if err != nil {
		s.note(r, "tested a place for alerts", d.Name, "failed", err.Error())
		s.refuse(w, http.StatusBadGateway, d.Kind.Label()+" did not take it: "+err.Error()+".")
		return
	}
	s.note(r, "tested a place for alerts", d.Name, "ok", "")
	s.reply(w, http.StatusOK, map[string]string{"said": said})
}

func (s *uiServer) removeAlert(w http.ResponseWriter, r *http.Request) {
	d, ok := s.findAlert(r.PathValue("name"))
	if !ok {
		s.refuse(w, http.StatusNotFound, "That is not one of the places alerts go.")
		return
	}
	if err := s.alerter().remove(d); err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not remove it.")
		return
	}
	s.note(r, "removed a place for alerts", d.Name, "ok", d.Kind.Label())
	s.reply(w, http.StatusOK, map[string]string{"state": "removed"})
}

// announce tells the places alerts go about a finished scan. It returns at
// once: the sending is done beside the queue, so a slow chat server does
// not hold up the next scan.
func (s *uiServer) announce(sc *uiScan, urgent, fresh []uiUrgent, compared bool) {
	list, err := s.alerts.List()
	if err != nil || len(list) == 0 || len(urgent) == 0 {
		return
	}
	s.mu.Lock()
	id, target, kind, by := sc.ID, sc.Target, sc.Kind, sc.By
	s.mu.Unlock()
	link := s.base + "/scan/" + id + "/"

	s.sending.Add(1)
	go func() {
		defer s.sending.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		record := func(d notify.Destination, action, outcome, detail string) {
			err := s.activity.Record(access.Event{Who: by, Role: "after a scan", Action: action, Target: d.Name, Outcome: outcome, Detail: detail})
			if err != nil {
				fmt.Fprintf(s.log, "the record of who did what could not be written: %v\n", err)
			}
		}
		s.alerter().tell(ctx, target, kind, link, urgent, fresh, compared, record)
	}()
}

// openTickets opens a ticket for each thing that needs someone now and has
// none yet at this destination.
func (a alerter) openTickets(ctx context.Context, d notify.Destination, secret string, urgent []uiUrgent, kind, link string, record func(notify.Destination, string, string, string)) (opened int, problem string) {
	for _, u := range urgent {
		if _, have := a.store.Ticket(d.Name, u.key); have {
			continue
		}
		if opened == uiTicketsAtOnce {
			break
		}
		f := u.fix
		if f == nil {
			// Not a fix from the plan: a credential, a sign of harm or a
			// model file. The ticket says what was found and what to do.
			f = &plain.Fix{Title: u.line, Target: u.where, Why: u.do}
		}
		var body strings.Builder
		fmt.Fprintf(&body, "What to do: %s\nWhere: %s\n", f.Title, f.Target)
		if f.Why != "" {
			fmt.Fprintf(&body, "Why: %s\n", f.Why)
		}
		if len(f.Vulns) > 0 {
			ids := append([]string(nil), f.Vulns...)
			sort.Strings(ids)
			more := ""
			if len(ids) > 20 {
				more, ids = fmt.Sprintf(" and %d more", len(ids)-20), ids[:20]
			}
			fmt.Fprintf(&body, "Vulnerabilities this deals with: %s%s\n", strings.Join(ids, ", "), more)
		}
		if !f.Due.IsZero() {
			fmt.Fprintf(&body, "Due: %s\n", f.Due.UTC().Format("2 January 2006"))
		}
		for i, step := range f.Steps {
			if i == 0 {
				body.WriteString("\nSteps:\n")
			}
			fmt.Fprintf(&body, "%d. %s\n", i+1, step)
		}
		if link != "" {
			fmt.Fprintf(&body, "\nThe full report, with each vulnerability explained: %s\n", link)
		}
		fmt.Fprintf(&body, "Opened by Krino after a scan of this %s.\n", kind)
		ref, where, err := a.sender.Open(ctx, d, secret, notify.Item{Key: u.key, Title: f.Title + " · " + repoOf(f.Target), Body: body.String(), Due: f.Due})
		if err != nil {
			problem = upperInitial(err.Error()) + "."
			record(d, "opened a ticket", "failed", err.Error())
			break // it will be tried again after the next scan
		}
		opened++
		_ = a.store.Remember(d.Name, u.key, notify.Opened{Ref: ref, Link: where, At: time.Now().UTC(), Title: f.Title})
		record(d, "opened a ticket", "ok", ref+": "+f.Title)
	}
	if opened > 0 || problem != "" {
		a.store.Sent(d.Name, time.Now().UTC(), problem)
	}
	return opened, problem
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
