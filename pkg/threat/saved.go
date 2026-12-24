package threat

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

// Options says where the exploitation data comes from.
type Options struct {
	// KEV, EPSS and EUVD are each a URL or a local file. Empty skips that
	// source.
	KEV, EPSS, EUVD string
	// KEVPin and EPSSPin are optional SHA-256 pins over the source bytes.
	KEVPin, EPSSPin string
	// Offline forbids connecting anywhere.
	Offline bool
	// Dir is where a copy of each source is kept after it is read from the
	// network, so that a later scan with no connection still has it. Empty
	// keeps none.
	Dir string
}

const (
	// EUVDURL lists the vulnerabilities the EU Vulnerability Database,
	// run by ENISA, marks as exploited.
	EUVDURL = "https://euvdservices.enisa.europa.eu/api/search?exploited=true"

	savedCopy = "saved copy"
	// savedMax is how old a saved copy may be and still be used. An old
	// list of what is under attack is worth more than none, as long as the
	// report says how old it is, which it does. Past this it says nothing
	// useful about the present.
	savedMax = 30 * 24 * time.Hour
	// euReuse is how long a fetched EU list is used before asking again.
	// It takes twenty requests to read; once a morning is enough.
	euReuse = 12 * time.Hour
	euName  = "EU Vulnerability Database"
)

var errOffline = errors.New("remote feed disabled in offline mode")

// LoadWith reads each source, keeping a copy of what it read from the
// network when o.Dir is set, and falling back on that copy when there is
// no connection or the source does not answer.
func LoadWith(ctx context.Context, o Options) *Intel {
	in := &Intel{KEV: map[string]KEVEntry{}, EPSS: map[string]float64{}, EU: map[string]EUEntry{}, sources: map[string]*sourceRead{}}
	for _, f := range []struct{ id, name, src, pin, file string }{
		{"cisa-kev", "CISA KEV", o.KEV, o.KEVPin, "kev.json"}, {"epss", "EPSS", o.EPSS, o.EPSSPin, "epss.csv.gz"},
	} {
		if f.src == "" && f.pin == "" {
			continue
		}
		// A pinned source is one the operator chose byte for byte. No
		// other copy stands in for it.
		kept := ""
		if remote(f.src) && o.Dir != "" && f.pin == "" {
			kept = filepath.Join(o.Dir, "attack-data", f.file)
		}
		var err error = errOffline
		m := &sourceRead{method: "local file"}
		if !(o.Offline && remote(f.src)) {
			if strings.HasPrefix(f.src, "https://") {
				m.method = "HTTPS"
			}
			if kept != "" {
				m.keep = &bytes.Buffer{}
			}
			in.sources[f.id] = m
			err = in.read(ctx, f.id, f.src, f.pin, m)
			m.attempted = time.Now().UTC()
			if err == nil && kept != "" {
				keep(kept, m.keep.Bytes())
			}
			m.keep = nil
		}
		if err != nil && kept != "" {
			if _, e := os.Stat(kept); e == nil {
				s := &sourceRead{method: savedCopy, saved: true}
				e = in.read(ctx, f.id, kept, "", s)
				s.attempted = time.Now().UTC()
				switch e {
				case nil:
					in.sources[f.id], m, err = s, s, nil
				case stale:
					s.expired = true
					in.sources[f.id], m, err = s, s, errSavedOld
				}
			} else if err == errOffline {
				err = errNoneSaved
			}
		}
		if err != nil {
			msg := "source unavailable or invalid"
			switch err {
			case stale, undated, future, mismatch, errOffline, errNoneSaved, errSavedOld:
				msg = err.Error()
			default:
				var status httpFailure
				if errors.As(err, &status) {
					msg = status.Error()
				}
			}
			if err == stale {
				m.expired = true
			}
			in.Missing = append(in.Missing, f.name+" ("+msg+")")
			continue
		}
		n := len(in.KEV)
		if f.id == "epss" {
			n = len(in.EPSS)
		}
		line := fmt.Sprintf("%s (%d records)", f.name, n)
		switch {
		case m.saved:
			line += " [saved copy, published " + m.issued.UTC().Format("2 Jan 2006") + "]"
		case m.issued.IsZero():
			line += " [undated local input, freshness unknown]"
		}
		in.Loaded = append(in.Loaded, line)
	}
	in.loadEU(ctx, o)
	return in
}

var (
	errNoneSaved = errors.New("no connection, and no copy has been saved yet")
	errSavedOld  = errors.New("no connection, and the saved copy is more than 30 days old")
)

func remote(src string) bool {
	return strings.HasPrefix(src, "https://") || strings.HasPrefix(src, "http://")
}

// keep saves a copy for a later scan. Failing to is not a failure of this
// scan, which already has the data.
func keep(path string, data []byte) {
	if os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		_ = fileguard.Store(path, data)
	}
}

// EUEntry is one vulnerability the EU Vulnerability Database marks as
// exploited.
type EUEntry struct {
	// ID is its number in that database: EUVD-2026-12345.
	ID string `json:"id"`
	// Since is the date the database gives for the exploitation.
	Since time.Time `json:"since,omitzero"`
}

// euList is the copy kept on disk: what was read, and when.
type euList struct {
	Fetched   time.Time          `json:"fetched"`
	Exploited map[string]EUEntry `json:"exploited"`
}

var euID = regexp.MustCompile(`^EUVD-[0-9]{4}-[0-9]{1,12}$`)

func (in *Intel) loadEU(ctx context.Context, o Options) {
	if o.EUVD == "" {
		return
	}
	now := time.Now().UTC()
	m := &sourceRead{method: "local file", attempted: now}
	fail := func(why string) {
		in.Missing = append(in.Missing, euName+" ("+why+")")
	}
	use := func(l *euList) {
		in.EU, m.issued = l.Exploited, l.Fetched
		in.sources["euvd"] = m
		line := fmt.Sprintf("%s (%d exploited)", euName, len(l.Exploited))
		if m.saved {
			line += " [saved copy, read " + l.Fetched.UTC().Format("2 Jan 2006") + "]"
		}
		in.Loaded = append(in.Loaded, line)
	}
	if !remote(o.EUVD) {
		// A file carried in by hand is in the form this package saves.
		l, err := readEU(o.EUVD)
		switch {
		case err != nil:
			fail("source unavailable or invalid")
		case now.Sub(l.Fetched) > savedMax:
			fail(stale.Error())
		default:
			use(l)
		}
		return
	}
	kept := ""
	if o.Dir != "" {
		kept = filepath.Join(o.Dir, "attack-data", "euvd-exploited.json")
	}
	var old *euList
	if kept != "" {
		if l, err := readEU(kept); err == nil && !l.Fetched.After(now) {
			old = l
		}
	}
	if old != nil && now.Sub(old.Fetched) < euReuse {
		m.method = "HTTPS"
		use(old)
		return
	}
	var err error = errOffline
	if !o.Offline {
		m.method = "HTTPS"
		var l *euList
		if l, err = fetchEU(ctx, o.EUVD, now); err == nil {
			if kept != "" {
				if data, e := json.Marshal(l); e == nil {
					keep(kept, data)
				}
			}
			use(l)
			return
		}
	}
	switch {
	case old != nil && now.Sub(old.Fetched) <= savedMax:
		m.method, m.saved = savedCopy, true
		use(old)
	case old != nil:
		fail(errSavedOld.Error())
	case err == errOffline && kept != "":
		fail(errNoneSaved.Error())
	case err == errOffline:
		fail(errOffline.Error())
	default:
		var status httpFailure
		if errors.As(err, &status) {
			fail(status.Error())
		} else {
			fail("source unavailable or invalid")
		}
	}
}

func readEU(path string) (*euList, error) {
	data, err := fileguard.Read(path, 32<<20, false)
	if err != nil {
		return nil, err
	}
	var l euList
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, err
	}
	if l.Fetched.IsZero() || len(l.Exploited) == 0 {
		return nil, errors.New("not a saved EU list")
	}
	for cve, e := range l.Exploited {
		if !cveID.MatchString(cve) || !euID.MatchString(e.ID) {
			return nil, errors.New("invalid entry in the saved EU list")
		}
	}
	return &l, nil
}

// fetchEU reads the whole exploited list, a page at a time. The database
// has no single file of it.
func fetchEU(ctx context.Context, src string, now time.Time) (*euList, error) {
	const size, maxPages = 100, 200
	out := &euList{Fetched: now, Exploited: map[string]EUEntry{}}
	total, seen := -1, 0
	for page := 0; page < maxPages; page++ {
		rc, err := open(ctx, fmt.Sprintf("%s&size=%d&page=%d", src, size, page))
		if err != nil {
			return nil, err
		}
		var doc struct {
			Total int `json:"total"`
			Items []struct {
				ID      string `json:"id"`
				Aliases string `json:"aliases"`
				Since   string `json:"exploitedSince"`
			} `json:"items"`
		}
		limited := &io.LimitedReader{R: rc, N: 16<<20 + 1}
		err = json.UnmarshalRead(limited, &doc)
		if e := rc.Close(); err == nil {
			err = e
		}
		if err != nil || limited.N <= 0 {
			return nil, errors.New("invalid page in the EU list")
		}
		if total < 0 {
			total = doc.Total
		}
		for _, it := range doc.Items {
			if !euID.MatchString(it.ID) {
				return nil, errors.New("invalid entry in the EU list")
			}
			e := EUEntry{ID: it.ID, Since: euTime(it.Since)}
			for _, a := range strings.Fields(it.Aliases) {
				if a = strings.ToUpper(a); cveID.MatchString(a) {
					if prev, ok := out.Exploited[a]; !ok || prev.ID > e.ID {
						out.Exploited[a] = e
					}
				}
			}
		}
		seen += len(doc.Items)
		if len(doc.Items) == 0 || seen >= total {
			break
		}
	}
	// The list moves while it is being read, so the count need not match
	// to the entry. Half of it missing is a failed read.
	if total <= 0 || seen < total-total/20 || len(out.Exploited) == 0 {
		return nil, errors.New("incomplete EU list")
	}
	return out, nil
}

// euTime reads the database's own date form: "Dec 23, 2026, 12:00:00 AM".
func euTime(s string) time.Time {
	s = strings.NewReplacer("\u202f", " ", "\u00a0", " ").Replace(strings.TrimSpace(s))
	for _, layout := range []string{"Jan 2, 2006, 3:04:05 PM", time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
