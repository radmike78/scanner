package plan

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"regexp"
	"strings"

	"github.com/radmike78/scanner/pkg/verify"
)

// LinuxPlan previews a single source recipe. A matching inventory comparison
// is useful for finding transaction drift but has no approval or trust value.
type LinuxPlan struct {
	Files             []ChangeSet          `json:"files"`
	Direct            map[string][2]string `json:"direct"`
	Manager           string               `json:"manager"`
	Base              [2]string            `json:"base"`
	TransactionSHA256 string               `json:"transaction_sha256,omitempty"`
	ComparedPackages  int                  `json:"compared_packages,omitempty"`
}

var (
	linuxDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// Keep exact release strings, including distributor revision and epoch.
	// In particular, do not strip an EL backport suffix before comparison.
	rpmArchSuffix = regexp.MustCompile(`[.](x86_64|aarch64|ppc64le|s390x|noarch|i686|src)$`)
	el9Version    = regexp.MustCompile(`^([0-9]{1,8}:)?[A-Za-z0-9][A-Za-z0-9._+~^]*-[0-9][A-Za-z0-9._+~^]*\.el9([_.][A-Za-z0-9._+~^]+)?$`)
	debPin        = regexp.MustCompile(`^([0-9]{1,8}:)?[0-9][a-zA-Z0-9.+~]*(-[a-zA-Z0-9.+~]+)*$`)
	apkPin        = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8})*[a-z]?(_(alpha|beta|pre|rc|p)[0-9]{0,8})?-r[0-9]{1,8}$`)
)

type linuxInstall struct {
	prefix  string
	manager verify.Manager
	eco     string
	version *regexp.Regexp
}

var linuxManagers = []linuxInstall{
	{"RUN apt-get update && apt-get install -y --no-install-recommends ", verify.ManagerAPT, "deb", debPin},
	{"RUN apk add --no-cache ", verify.ManagerAPK, "apk", apkPin},
	{"RUN dnf install -y ", verify.ManagerDNF, "rpm", el9Version},
	{"RUN microdnf install -y ", verify.ManagerMicroDNF, "rpm", el9Version},
	{"RUN dnf upgrade -y ", verify.ManagerDNF, "rpm", el9Version},
}

func (m linuxInstall) validVersion(v string) bool {
	return len(v) <= 128 && m.version.MatchString(v) && (m.eco != "rpm" || !rpmArchSuffix.MatchString(v))
}

func (m linuxInstall) parse(arg string) (string, string, bool) {
	name, v, found := strings.Cut(arg, "=")
	if m.eco == "rpm" {
		// RPM names may contain hyphens. Version and release cannot.
		last := strings.LastIndexByte(arg, '-')
		if last <= 0 {
			return "", "", false
		}
		sep := strings.LastIndexByte(arg[:last], '-')
		if sep <= 0 {
			return "", "", false
		}
		name, v, found = arg[:sep], arg[sep+1:], true
	}
	ok := found && name != "FROM" && m.validVersion(v) && verify.ValidatePackage(m.manager, name, v) == nil
	return name, v, ok
}

// Collect all pins in one native transaction, including unchanged direct
// constraints. Never generate one RUN per target, which can mask conflicts.
func (p *LinuxPlan) collect(src SourceInput, data []byte, at int, targets map[string][2]string) ([]Edit, error) {
	line, tail, _ := strings.Cut(string(data[at:]), "\n")
	if tail != "" {
		user, ok := strings.CutPrefix(strings.TrimSuffix(tail, "\n"), "USER ")
		if !ok || verify.ValidateUser(user) != nil {
			return nil, errors.New("only a final literal USER is supported after the install")
		}
	}
	for _, m := range linuxManagers {
		args, ok := strings.CutPrefix(line, m.prefix)
		if !ok {
			continue
		}
		p.Manager = string(m.manager)
		at += len(m.prefix)
		var edits []Edit
		for arg := range strings.SplitSeq(args, " ") {
			name, v, ok := m.parse(arg)
			if !ok || len(p.Direct) >= 128 {
				return nil, errors.New("require 1 to 128 exact distribution package pins")
			}
			if _, exists := p.Direct[name]; exists {
				return nil, errors.New("package is pinned more than once")
			}
			p.Direct[name] = [2]string{v, v}
			if pair, change := targets[name]; change {
				if v != pair[0] || !m.validVersion(pair[1]) || !validPair(m.eco, name, v, pair[1]) {
					return nil, errors.New("expected an exact source version and a newer distribution build")
				}
				e := src.edit(data, at+len(arg)-len(v), v, pair[1])
				if e == nil {
					return nil, errors.New("package pin moved")
				}
				edits = append(edits, *e)
				p.Direct[name] = pair
			}
			at += len(arg) + 1
		}
		return edits, nil
	}
	return nil, errors.New("expected one supported package transaction")
}

// CoordinateLinux only considers a reviewed, digest-pinned, single-stage
// recipe. Input names are grammar keys and are never used as filesystem paths.
// The caller must authenticate original bytes and vendor targets before use.
func CoordinateLinux(sources map[string][]byte, targets map[string][2]string) (*LinuxPlan, map[string][]byte, error) {
	recipe := ""
	for key, raw := range sources {
		if len(raw) == 0 || len(raw) > 128<<10 {
			return nil, nil, errors.New("input missing or over 128 KiB")
		}
		switch key {
		case "Containerfile", "Dockerfile":
			if recipe != "" {
				return nil, nil, errors.New("select only one recipe")
			}
			recipe = key
		case "linux-transaction.json", "before.tsv", "after.tsv":
		default:
			return nil, nil, errors.New("unsupported input file")
		}
	}
	if recipe == "" || len(targets) == 0 || len(targets) > 129 {
		return nil, nil, errors.New("supply a recipe and exact replacement targets")
	}
	data := sources[recipe]
	src := SourceInput{Name: recipe, SHA256: fingerprint(data)}
	line, body, _ := strings.Cut(string(data), "\n")
	ref, ok := strings.CutPrefix(line, "FROM ")
	repo, digest, _ := strings.Cut(ref, "@")
	// Require an explicit registry and no tag. Keep the repository fixed.
	host, path, qualified := strings.Cut(repo, "/")
	if !src.Matches(data) || !ok || !qualified || (!strings.ContainsAny(host, ".:") && host != "localhost") ||
		strings.Contains(path, ":") || verify.ValidateImageRef(ref) != nil || !linuxDigest.MatchString(digest) {
		return nil, nil, errors.New("supply one fully qualified FROM image pinned by sha256 without a tag")
	}
	p := &LinuxPlan{Manager: "Base image", Direct: map[string][2]string{}, Base: [2]string{digest, digest}}
	var edits []Edit
	if change, ok := targets["FROM"]; ok {
		if digest != change[0] || !linuxDigest.MatchString(change[1]) || change[1] == digest {
			return nil, nil, errors.New("base digest mismatch or invalid replacement")
		}
		p.Base = change
		edit := src.edit(data, len(line)-len(digest), digest, change[1])
		if edit == nil {
			return nil, nil, errors.New("base digest moved")
		}
		edits = append(edits, *edit)
	}
	if body != "" {
		extra, err := p.collect(src, data, len(line)+1, targets)
		if err != nil {
			return nil, nil, err
		}
		edits = append(edits, extra...)
	}
	if len(edits) != len(targets) {
		return nil, nil, errors.New("every target must match exactly one direct pin or FROM")
	}
	changes := src.Combine(data, edits)
	if changes == nil {
		return nil, nil, errors.New("conflicting or oversized recipe")
	}
	p.Files = []ChangeSet{*changes}
	var out bytes.Buffer
	cursor := 0
	for _, e := range changes.Edits {
		out.Write(data[cursor:e.Offset])
		out.WriteString(e.After)
		cursor = e.Offset + len(e.Before)
	}
	out.Write(data[cursor:])
	if fingerprint(out.Bytes()) != changes.Candidate {
		return nil, nil, errors.New("candidate hash mismatch")
	}
	raw := sources["linux-transaction.json"]
	if sources["before.tsv"] != nil || sources["after.tsv"] != nil {
		if raw != nil {
			return nil, nil, errors.New("select only one package comparison")
		}
		original, ok := p.query(sources["before.tsv"], changes.SHA256)
		result, done := p.query(sources["after.tsv"], changes.Candidate)
		if !ok || !done {
			return nil, nil, errors.New("use matching recipe hashes and complete package query exports")
		}
		var err error
		raw, err = json.Marshal(linuxTransaction{changes.SHA256, changes.Candidate, p.Manager, original, result}, json.Deterministic(true))
		if err != nil {
			return nil, nil, errors.New("could not normalize package exports")
		}
	}
	if raw != nil {
		if err := p.compareTransaction(raw); err != nil {
			return nil, nil, err
		}
	}
	return p, map[string][]byte{recipe: out.Bytes()}, nil
}

// linuxTransaction is a normalization of before/after package inventories,
// not a claim that a solver succeeded. Use the same native query on both
// images. Multi-arch duplicates are deliberately unsupported.
type linuxTransaction struct {
	Source    string               `json:"source_sha256"`
	Candidate string               `json:"candidate_sha256"`
	Manager   string               `json:"manager"`
	Original  map[string][2]string `json:"original"` // binary name -> [version, architecture]
	Result    map[string][2]string `json:"result"`
}

var linuxArch = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

func (p *LinuxPlan) compareTransaction(raw []byte) error {
	var t linuxTransaction
	if len(p.Direct) == 0 || json.Unmarshal(raw, &t, json.RejectUnknownMembers(true)) != nil ||
		t.Source != p.Files[0].SHA256 || t.Candidate != p.Files[0].Candidate || t.Manager != p.Manager ||
		len(t.Original) < len(p.Direct) || len(t.Original) > 2048 || len(t.Original) != len(t.Result) {
		return errors.New("package inventories do not match the recipe pair")
	}
	for name, old := range t.Original {
		next, ok := t.Result[name]
		if !ok || next[1] != old[1] || !linuxArch.MatchString(old[1]) ||
			verify.ValidatePackage(verify.Manager(p.Manager), name, old[0]) != nil {
			return errors.New("unexpected package or architecture change")
		}
		if _, direct := p.Direct[name]; !direct && old != next {
			return errors.New("unreviewed dependency change")
		}
	}
	for name, pair := range p.Direct {
		if !p.exact(t.Original[name][0], pair[0]) || !p.exact(t.Result[name][0], pair[1]) {
			return errors.New("observed package does not match the reviewed pin")
		}
	}
	p.TransactionSHA256 = fingerprint(raw)
	p.ComparedPackages = len(t.Original)
	return nil
}

// RPM exports always include EPOCHNUM. Pins frequently omit zero.
func (p *LinuxPlan) exact(observed, pin string) bool {
	if p.Manager == string(verify.ManagerDNF) || p.Manager == string(verify.ManagerMicroDNF) {
		return strings.TrimPrefix(observed, "0:") == strings.TrimPrefix(pin, "0:")
	}
	return observed == pin
}

var linuxEVR = regexp.MustCompile(`^[0-9]{1,8}:[a-zA-Z0-9._+~^]+-[a-zA-Z0-9._+~^]+$`)

// Use the existing collection formats after a one-line recipe binding. This
// stricter comparison requires exactly one installed architecture per name.
func (p *LinuxPlan) query(raw []byte, hash string) (map[string][2]string, bool) {
	header, body, ok := strings.Cut(string(raw), "\n")
	if !ok || header != "recipe_sha256\t"+hash || !strings.HasSuffix(body, "\n") {
		return nil, false
	}
	rows := map[string][2]string{}
	for line := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		columns := strings.SplitN(line, "\t", 5)
		switch verify.Manager(p.Manager) {
		case verify.ManagerAPT:
			if len(columns) != 4 || columns[2] != "installed" || columns[3] != "ok" {
				return nil, false
			}
		case verify.ManagerDNF, verify.ManagerMicroDNF:
			if len(columns) != 2 || !linuxEVR.MatchString(columns[1]) {
				return nil, false
			}
		default:
			return nil, false
		}
		name, arch, found := strings.Cut(columns[0], ":")
		if _, duplicate := rows[name]; !found || duplicate || len(rows) >= 2048 {
			return nil, false
		}
		rows[name] = [2]string{columns[1], arch}
	}
	return rows, true
}
