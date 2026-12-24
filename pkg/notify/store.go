package notify

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

// Store keeps the destinations, and which tickets have been opened, in one
// file. Secrets are not in it: each destination names the file its own is
// kept in.
type Store struct {
	Path string
	mu   sync.Mutex
}

// Opened is a ticket Krino opened.
type Opened struct {
	Ref  string    `json:"ref"`
	Link string    `json:"link,omitempty"`
	At   time.Time `json:"at"`
	// Title is what the ticket was for, so the list can be read.
	Title string `json:"title"`
}

type file struct {
	Destinations []Destination `json:"destinations"`
	// Tickets are the tickets opened, by destination and then by the key
	// of the fix each is for.
	Tickets map[string]map[string]Opened `json:"tickets,omitempty"`
}

// MaxDestinations bounds the list.
const MaxDestinations = 20

func (s *Store) read() (file, error) {
	var f file
	data, err := fileguard.Read(s.Path, 4<<20, true)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return f, errors.New("the alerts file could not be read")
	}
	return f, nil
}

func (s *Store) write(f file) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	sort.Slice(f.Destinations, func(i, j int) bool { return f.Destinations[i].Name < f.Destinations[j].Name })
	return fileguard.Replace(s.Path, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(f)
	})
}

// List returns the destinations, by name.
func (s *Store) List() ([]Destination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	return f.Destinations, err
}

// Put adds a destination. A name already in use is refused: changing
// where alerts go is done by removing and adding, so that the record of
// who did it has both steps.
func (s *Store) Put(d Destination) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	for _, have := range f.Destinations {
		if have.Name == d.Name {
			return errors.New("there is already one called " + d.Name)
		}
	}
	if len(f.Destinations) >= MaxDestinations {
		return errors.New("there are already as many as Krino keeps")
	}
	f.Destinations = append(f.Destinations, d)
	return s.write(f)
}

// Remove takes a destination away, with the record of its tickets, and
// returns it.
func (s *Store) Remove(name string) (Destination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return Destination{}, err
	}
	for i, d := range f.Destinations {
		if d.Name == name {
			f.Destinations = append(f.Destinations[:i], f.Destinations[i+1:]...)
			delete(f.Tickets, name)
			return d, s.write(f)
		}
	}
	return Destination{}, os.ErrNotExist
}

// Sent records how an attempt went.
func (s *Store) Sent(name string, at time.Time, problem string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return
	}
	for i := range f.Destinations {
		if f.Destinations[i].Name == name {
			f.Destinations[i].LastSent, f.Destinations[i].LastError = at, problem
			_ = s.write(f)
			return
		}
	}
}

// Ticket returns the ticket already opened at a destination for a fix.
func (s *Store) Ticket(name, key string) (Opened, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return Opened{}, false
	}
	o, ok := f.Tickets[name][key]
	return o, ok
}

// maxTickets bounds how many opened tickets are remembered for one
// destination. Past it the oldest are forgotten.
const maxTickets = 2000

// Remember records a ticket as opened.
func (s *Store) Remember(name, key string, o Opened) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	if f.Tickets == nil {
		f.Tickets = map[string]map[string]Opened{}
	}
	if f.Tickets[name] == nil {
		f.Tickets[name] = map[string]Opened{}
	}
	f.Tickets[name][key] = o
	if t := f.Tickets[name]; len(t) > maxTickets {
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return t[keys[i]].At.Before(t[keys[j]].At) })
		for _, k := range keys[:len(t)-maxTickets] {
			delete(t, k)
		}
	}
	return s.write(f)
}

// Tickets lists the tickets opened at a destination, newest first.
func (s *Store) Tickets(name string) []Opened {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return nil
	}
	var out []Opened
	for _, o := range f.Tickets[name] {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}
