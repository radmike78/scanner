package access

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one thing somebody did, or tried to do, in the console.
type Event struct {
	Time time.Time `json:"time"`
	// Who is the sign-in name, or empty when nobody was signed in.
	Who string `json:"who,omitempty"`
	// Role describes what they were when they did it.
	Role string `json:"role,omitempty"`
	// Action says what was done in a few plain words: "signed in",
	// "started a scan", "ran a fix".
	Action string `json:"action"`
	// Target is what it was done to: an image, a person, a connection.
	Target string `json:"target,omitempty"`
	// Outcome is "ok", "refused" or "failed".
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
	// From is the address the request came from.
	From string `json:"from,omitempty"`
}

// Activity is the record of who did what. It is a file of one JSON object
// per line that is only ever added to, private to whoever runs the console.
type Activity struct {
	Path string

	mu sync.Mutex
}

const (
	activityTail  = 2 << 20
	activityField = 300
)

func clip(s string) string {
	if len(s) > activityField {
		return s[:activityField] + "…"
	}
	return s
}

// Record adds an event. A console that cannot write its record says so
// rather than carry on unrecorded, so the error is returned.
func (a *Activity) Record(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Who, e.Action, e.Target, e.Detail, e.From = clip(e.Who), clip(e.Action), clip(e.Target), clip(e.Detail), clip(e.From)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	dir := filepath.Dir(a.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(filepath.Base(a.Path), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return errors.Join(err, f.Close())
}

// Recent returns the latest events, newest first.
func (a *Activity) Recent(n int) ([]Event, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	dir := filepath.Dir(a.Path)
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(a.Path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	start := max(info.Size()-activityTail, 0)
	raw, err := io.ReadAll(io.NewSectionReader(f, start, activityTail))
	if err != nil {
		return nil, err
	}
	if start > 0 {
		// The first line is probably cut in half.
		if i := bytes.IndexByte(raw, '\n'); i >= 0 {
			raw = raw[i+1:]
		}
	}
	var all []Event
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Action != "" {
			all = append(all, e)
		}
	}
	if len(all) > n {
		all = all[len(all)-n:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all, nil
}
