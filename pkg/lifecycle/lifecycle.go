// Package lifecycle says whether the platforms an image is built on still
// receive security fixes.
//
// An unsupported OS release is a finding in its own right: every
// vulnerability discovered in it from now on will have no fix, and no scanner
// will report the ones nobody looks for. The same goes for the Go toolchain
// that built a program — the standard library is compiled in, and an
// unsupported Go release gets no standard-library fixes.
//
// Support dates come from endoflife.date, cached on disk so an air-gapped
// scan can carry them. A product it cannot look up is a gap, never "supported".
package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
)

// BaseURL is the endoflife.date API. A var for tests.
var BaseURL = "https://endoflife.date/api/"

// Options configure Check.
type Options struct {
	CacheDir string
	Offline  bool
	MaxAge   time.Duration
	Now      time.Time
	Client   *http.Client
}

type cycle struct {
	Cycle           string `json:"cycle"`
	EOL             any    `json:"eol"`
	Support         any    `json:"support"`
	ExtendedSupport any    `json:"extendedSupport"`
	Latest          string `json:"latest"`
}

// Check returns the lifecycle of the asset's OS release and of the Go
// toolchains that built its programs, and the gaps it could not fill.
func Check(ctx context.Context, a *asset.Asset, opt Options) ([]asset.Lifecycle, []string) {
	if opt.Now.IsZero() {
		opt.Now = time.Now().UTC()
	}
	if opt.MaxAge == 0 {
		opt.MaxAge = 7 * 24 * time.Hour
	}
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: 20 * time.Second}
	}
	type want struct {
		product, cycle, label string
		// runtime is set for a language runtime, with the version found.
		runtime bool
		version string
	}
	var wants []want
	var gaps []string
	if p, c := osProduct(a.Platform); p != "" {
		wants = append(wants, want{product: p, cycle: c, label: a.Platform.Distro + " " + a.Platform.DistroVersion})
	}
	seen := map[string]bool{}
	// Language runtimes nobody's package manager installed: whether their
	// release line still gets fixes, and what its latest release is.
	for _, p := range a.Packages {
		if p.Type != asset.TypeRuntime || p.ManagedBy != "" {
			continue
		}
		product, cycle, label := runtimeProduct(p)
		if product == "" {
			gaps = append(gaps, fmt.Sprintf("support status of %s %s could not be checked: no source of support dates is known for it", p.Name, p.Version))
			continue
		}
		if product == "go" {
			seen[cycle] = true
		}
		where := ""
		if len(p.Locations) > 0 {
			where = " in " + p.Locations[0]
		}
		wants = append(wants, want{product, cycle, label + " " + p.Version + where, true, p.Version})
	}
	for _, b := range a.Binaries {
		if b.Language != "go" {
			continue
		}
		v := strings.TrimPrefix(strings.Fields(b.Toolchain + " ")[0], "go")
		parts := strings.Split(v, ".")
		if len(parts) < 2 || seen[parts[0]+"."+parts[1]] {
			continue
		}
		c := parts[0] + "." + parts[1]
		seen[c] = true
		wants = append(wants, want{product: "go", cycle: c, label: "Go " + c + " (built " + b.Path + ")"})
	}

	var out []asset.Lifecycle
	for _, w := range wants {
		cycles, err := load(ctx, w.product, opt)
		if err != nil {
			gaps = append(gaps, fmt.Sprintf("support status of %s could not be checked: %v", w.label, err))
			continue
		}
		var found *cycle
		for i := range cycles {
			if cycles[i].Cycle == w.cycle {
				found = &cycles[i]
				break
			}
		}
		if found == nil {
			gaps = append(gaps, fmt.Sprintf("endoflife.date has no %s release %q, so its support status is unknown", w.product, w.cycle))
			continue
		}
		l := judge(w.product, w.cycle, w.label, *found, opt.Now)
		if w.runtime {
			l.Runtime = true
			switch {
			case !l.Supported:
				l.Detail += ". Move to a release line that still gets fixes"
			case l.Latest != "" && plainNumbering[w.product] && older(w.version, l.Latest):
				// Supported, and not what that support has produced: the
				// releases in between are where its security fixes are.
				// Said only where the two numbers are counted the same
				// way: each maker of a Java runtime numbers its releases
				// in a way of its own.
				l.Behind = true
				l.Detail = fmt.Sprintf("%s is behind its own release line: the latest is %s, and the releases in between carry its security fixes", w.label, l.Latest)
				if l.EOL != "" {
					l.Detail += fmt.Sprintf(". The line is supported until %s", l.EOL)
				}
			}
		}
		out = append(out, l)
	}
	return out, gaps
}

// runtimeProduct maps a language runtime onto endoflife.date's product and
// release names, and what to call it.
func runtimeProduct(p asset.Package) (product, cycle, label string) {
	parts := strings.Split(p.Version, ".")
	major := parts[0]
	minor := major
	if len(parts) >= 2 {
		minor = parts[0] + "." + parts[1]
	}
	switch p.Name {
	case "node":
		return "nodejs", major, "Node.js"
	case "python":
		return "python", minor, "Python"
	case "go":
		return "go", minor, "The Go toolchain"
	case "openjdk":
		// A Java runtime whose maker the release file does not name: there
		// is nobody's support dates to look up.
		return "", "", ""
	}
	if _, known := javaLabels[p.Name]; known {
		// Java 8 calls itself 1.8.0.
		if major == "1" && len(parts) >= 2 {
			major = parts[1]
		}
		return p.Name, major, javaLabels[p.Name]
	}
	return "", "", ""
}

// javaLabels are the Java runtimes whose makers publish support dates,
// by the name endoflife.date files them under.
var javaLabels = map[string]string{
	"eclipse-temurin": "Java (Eclipse Temurin)", "amazon-corretto": "Java (Amazon Corretto)", "azul-zulu": "Java (Azul Zulu)",
	"microsoft-build-of-openjdk": "Java (Microsoft Build of OpenJDK)", "redhat-build-of-openjdk": "Java (Red Hat build of OpenJDK)",
	"bellsoft-liberica": "Java (BellSoft Liberica)", "sapmachine": "Java (SapMachine)", "ibm-semeru-runtime": "Java (IBM Semeru)",
	"graalvm-ce": "Java (GraalVM)", "oracle-jdk": "Java (Oracle JDK)",
}

func judge(product, cyc, label string, c cycle, now time.Time) asset.Lifecycle {
	l := asset.Lifecycle{Product: product, Cycle: cyc, Latest: c.Latest, Source: BaseURL + product + ".json", Supported: true}
	eol, eolSet := date(c.EOL)
	sec, secSet := date(c.Support)
	if b, ok := c.EOL.(bool); ok && b {
		l.Supported = false
	}
	if eolSet {
		l.EOL = eol.Format("2006-01-02")
	}
	// "support" is the end of regular support for products that have an
	// extended period after it (Debian LTS, Ubuntu ESM). Security fixes end
	// at EOL; regular support ending first is reported, not counted as EOL.
	if secSet {
		l.SecurityUntil = sec.Format("2006-01-02")
	}
	switch {
	case eolSet && now.After(eol):
		l.Supported = false
		l.Detail = fmt.Sprintf("%s stopped receiving security fixes on %s", label, l.EOL)
	case !l.Supported:
		l.Detail = label + " is end-of-life"
	case secSet && now.After(sec) && eolSet:
		l.Detail = fmt.Sprintf("%s is past regular support (%s) and in extended support until %s", label, l.SecurityUntil, l.EOL)
	case eolSet:
		l.Detail = fmt.Sprintf("%s is supported until %s", label, l.EOL)
	default:
		l.Detail = label + " is supported (no end date announced)"
	}
	if c.Latest != "" {
		l.Detail += "; latest release " + c.Latest
	}
	return l
}

func date(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

// osProduct maps a distro onto endoflife.date's product and release names.
func osProduct(p asset.Platform) (string, string) {
	v := p.DistroVersion
	major := strings.Split(v, ".")[0]
	minor := func() string {
		parts := strings.Split(v, ".")
		if len(parts) >= 2 {
			return parts[0] + "." + parts[1]
		}
		return v
	}
	switch p.Distro {
	case "debian":
		return "debian", major
	case "ubuntu":
		return "ubuntu", minor()
	case "alpine":
		return "alpine-linux", minor()
	case "rhel":
		return "rhel", major
	case "rocky":
		return "rocky-linux", major
	case "almalinux":
		return "almalinux", major
	case "amzn":
		return "amazon-linux", major
	case "wolfi":
		return "", "" // rolling: there is no release to fall out of support
	}
	return "", ""
}

func load(ctx context.Context, product string, opt Options) ([]cycle, error) {
	path := filepath.Join(opt.CacheDir, "eol", product+".json")
	if fi, err := os.Lstat(path); err == nil && !fi.ModTime().After(time.Now()) && (opt.Offline || time.Since(fi.ModTime()) < opt.MaxAge) {
		return readCycles(path)
	}
	if opt.Offline {
		return nil, fmt.Errorf("not in the offline cache")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, BaseURL+product+".json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := opt.Client.Do(req)
	if err != nil {
		if _, serr := os.Stat(path); serr == nil {
			return readCycles(path)
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("endoflife.date answered %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20+1))
	if err != nil {
		return nil, err
	}
	var cycles []cycle
	if len(raw) > 4<<20 {
		return nil, errors.New("lifecycle response too large")
	}
	if err := json.Unmarshal(raw, &cycles); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := fileguard.Store(path, raw); err != nil {
		return nil, err
	}
	return cycles, nil
}

func readCycles(path string) ([]cycle, error) {
	if st, err := os.Lstat(path); err != nil || st.ModTime().After(time.Now()) {
		return nil, errors.New("invalid cycle cache")
	}
	raw, err := fileguard.Read(path, 4<<20, false)
	if err != nil {
		return nil, err
	}
	var cycles []cycle
	return cycles, json.Unmarshal(raw, &cycles)
}

// older reports whether version a comes before b, comparing the numbers
// between the dots. It is for release numbers such as 20.11.0 and 3.12.4,
// which is all a runtime's version is.
func older(a, b string) bool {
	num := func(s string) []int {
		var out []int
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
			n := 0
			for _, c := range part {
				if n < 1<<30 {
					n = n*10 + int(c-'0')
				}
			}
			out = append(out, n)
		}
		return out
	}
	x, y := num(a), num(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

// plainNumbering are the runtimes whose latest release, as endoflife.date
// gives it, is numbered the way the runtime numbers itself.
var plainNumbering = map[string]bool{"nodejs": true, "python": true, "go": true}
