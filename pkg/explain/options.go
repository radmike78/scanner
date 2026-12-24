package explain

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/plan"
	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/verify"
)

// A scanner that says "upgrade" has told you the most disruptive thing it
// could. There is nearly always more than one way to deal with a
// vulnerability, and they differ most in how much they change: a vendor's
// backported package inside the release you already run changes almost
// nothing, a move to a new major version can take weeks.
//
// So every fix in a report lists its options with the smallest change first,
// says what each one needs and how long it lasts, and marks the ones Krino
// can write an Ansible playbook for. Nobody is pushed to a bigger change
// than the one that closes the vulnerability.

// Disruption is how much a way of dealing with something changes.
type Disruption string

// From least to most.
const (
	// DisruptNone changes nothing that runs: watching, or a recorded exception.
	DisruptNone Disruption = "none"
	// DisruptSmallest changes only the affected packages, to the vendor's
	// own fixed builds, or a library by a patch release.
	DisruptSmallest Disruption = "smallest"
	// DisruptSmall rebuilds the same application on a patched base, or moves
	// a library by a minor release.
	DisruptSmall Disruption = "small"
	// DisruptSettings changes how something is deployed, not the software.
	DisruptSettings Disruption = "settings"
	// DisruptLarge moves to a new major version or operating system release.
	DisruptLarge Disruption = "large"
)

// Label says it in a few words.
func (d Disruption) Label() string {
	switch d {
	case DisruptNone:
		return "Nothing that runs changes"
	case DisruptSmallest:
		return "Smallest change"
	case DisruptSmall:
		return "Small change"
	case DisruptSettings:
		return "A change to settings, not software"
	case DisruptLarge:
		return "Large change"
	}
	return string(d)
}

func (d Disruption) rank() int {
	return map[Disruption]int{DisruptSmallest: 0, DisruptSmall: 1, DisruptLarge: 2, DisruptSettings: 3, DisruptNone: 4}[d]
}

// FixOption is one way of dealing with what a fix covers.
type FixOption struct {
	Rank int `json:"rank"`
	// Kind is a stable name for automation: update_in_place, rebuild,
	// update_library, backport, move_release, remove, contain, wait,
	// exception, change_startup.
	Kind  string `json:"kind"`
	Title string `json:"title"`
	// What says what it changes and what it leaves alone.
	What            string     `json:"what_it_changes"`
	Disruption      Disruption `json:"disruption"`
	DisruptionLabel string     `json:"disruption_label"`
	// Fixes is true when it removes the vulnerable software, and false for
	// options that only reduce the risk or record a decision.
	Fixes bool `json:"removes_the_vulnerability"`
	// Risk is how likely the change is to break something, in words, with
	// the reason. Empty when nothing that runs changes.
	Risk string `json:"risk_of_breaking,omitempty"`
	// Lasts says how long it holds.
	Lasts string `json:"how_long_it_lasts,omitempty"`
	// Needs is what you need to carry it out.
	Needs []string `json:"what_you_need,omitempty"`
	// Unconfirmed is set when Krino cannot tell whether the option is
	// actually available, with the reason in What.
	Unconfirmed bool `json:"availability_not_confirmed,omitempty"`
	// Playbook is set when Krino can write an Ansible playbook that does it.
	Playbook    bool `json:"ansible_playbook,omitempty"`
	Recommended bool `json:"recommended,omitempty"`
	// Partial is set when the option closes some of the vulnerabilities
	// and leaves others open, with the numbers in its title.
	Partial bool `json:"closes_only_some,omitempty"`
}

// Patch is what a playbook needs to update the affected packages inside an
// existing image: which image, with which package manager, and what.
type Patch struct {
	// Image is the reference that was scanned; Digest pins exactly what
	// was scanned, so the fix is built on that and nothing newer.
	Image   string `json:"image"`
	Digest  string `json:"digest"`
	OS      string `json:"os,omitempty"`
	Manager string `json:"package_manager"`
	// Packages are the installed packages to update, by the names the
	// package manager knows them by.
	Packages []string `json:"packages"`
	// User is the user the image runs as, restored after the update.
	User string `json:"user,omitempty"`
	// Closes are the vulnerabilities the update is expected to remove.
	Closes []string `json:"closes"`
	// Versions gives the exact version to install for each package, for a
	// library. An operating system package has none: the vendor's
	// repository decides, within the release the image already uses.
	Versions map[string]string `json:"versions,omitempty"`
	// Tool is the program that installs a library: pip or pip3.
	Tool string `json:"tool,omitempty"`
}

// optionsFor lists the ways to deal with one planned action, smallest change
// first, and the package update a playbook could carry out, if there is one.
func optionsFor(act *plan.Action, a *asset.Asset, fs []finding.Finding, lead *Vuln) ([]FixOption, *Patch) {
	var out []FixOption
	var patch *Patch
	osName := "the operating system"
	if a != nil && a.Platform.Distro != "" {
		osName = strings.TrimSpace(a.Platform.Distro + " " + a.Platform.DistroVersion)
	}

	switch {
	case act.Kind == remediate.KindRemovePackage:
		out = append(out, FixOption{Kind: "remove", Title: "Remove the package", Disruption: DisruptSmall, Fixes: true,
			What:  "Take the package out of the image and rebuild. It is reported as malicious, so there is no safe version to move to.",
			Risk:  "Anything that depends on it will stop working, which is the point. Find out what installed it before rebuilding.",
			Lasts: "For good, as long as whatever installed it is corrected too.",
			Needs: []string{"The application's build files"}})

	case act.Kind == remediate.KindRuntimeDependency:
		out = append(out, FixOption{Kind: "change_startup", Title: "Change what installs it when the container starts", Disruption: DisruptSmall, Fixes: true,
			What:  "This package is not part of the image: something installs it at start-up. Rebuilding the image would change nothing. Change the start-up step to install a fixed version, or better, install it when the image is built.",
			Risk:  "Depends on the version chosen. Installing at build time also stops the software changing under you between restarts.",
			Lasts: "For good.",
			Needs: []string{"The start-up script or entrypoint that installs it"}})

	case act.Kind == remediate.KindMitigate || act.Kind == remediate.KindAccept:
		// Nothing to install. These are decisions, not changes.
		out = append(out, FixOption{Kind: "wait", Title: "Watch for the vendor's fix", Disruption: DisruptNone,
			What:  "No fixed version has been published. Krino checks again on every scan and this will move up the plan as soon as one is.",
			Lasts: "Until a fix is published."})
		if lead != nil && lead.Until != "" && act.Kind == remediate.KindMitigate {
			out = append(out, containOption(lead))
		}
		// The plan says in its title when a package is not part of the
		// base system and so could be taken out.
		if strings.Contains(act.Title, "remove it if") {
			out = append(out, FixOption{Kind: "remove", Title: "Remove the package, if the application does not use it", Disruption: DisruptSmall, Fixes: true, Unconfirmed: true,
				What:  "A package that is not installed cannot be attacked, and it stays fixed when the next advisory comes. Krino has not watched this image run, so it cannot tell you whether the application uses the package: check before removing it, including start-up scripts and scheduled jobs.",
				Risk:  "Low if nothing uses it. Whatever does use it will fail, so test the image after removing it.",
				Lasts: "For good.",
				Needs: []string{"The application's Containerfile and build", "Knowledge of whether the application uses the package"}})
		}
		out = append(out, FixOption{Kind: "exception", Title: "Record a decision to accept it for now", Disruption: DisruptNone,
			What:  "Write down who accepted the risk, why, and the date it must be looked at again, so it is a decision and not something forgotten. In krino ui that is Administration, Accepted risks: the vulnerability then leaves the plan until that date and is listed in every report with the reason.",
			Lasts: "Until the date you set."})

	case osPackages(fs) && a != nil && (a.Kind == asset.KindContainerImage):
		fixable := 0
		for _, f := range fs {
			if f.FixedVersion != "" {
				fixable++
			}
		}
		line := "The fixes are the vendor's own, made for " + osName + ", the release the image already uses. The vendor keeps these compatible within a release, so software built against the old packages keeps working."
		patch = patchFor(act, a, fs, osName)
		if patch != nil {
			out = append(out, FixOption{Kind: "update_in_place", Disruption: DisruptSmallest, Fixes: true, Playbook: true,
				Title: "Update only the affected packages, in the image you already have",
				What: fmt.Sprintf("Adds one layer on top of the exact image that was scanned, updating %s to the vendor's fixed builds. The application, its files and its settings are not touched, and nothing has to be rebuilt from source. The image gets bigger, because the old packages stay in the layers underneath.",
					plural(len(patch.Packages), "installed package", "installed packages")),
				Risk:  "Low. " + line,
				Lasts: "Until the image is next built from its old base, which would bring the old packages back. Do the rebuild below at the next build so the fix stays.",
				Needs: []string{"Podman, run as your normal user. If Podman needs escalated privileges on your machine, the playbook can use become for those steps when you allow it", "Access to the vendor's package repositories from where you build"}})
		}
		rebuild := FixOption{Kind: "rebuild", Disruption: DisruptSmall, Fixes: true,
			Title: "Rebuild the application on the patched base image",
			What:  "Build the application again from its own source, on the current build of the same " + osName + " base image. Every package with a fix is updated, and every later build keeps it.",
			Risk:  "Low. " + line + " A rebuild also picks up every other package update in the base, so run the application's tests.",
			Lasts: "For good. This is the lasting fix.",
			Needs: []string{"The application's Containerfile and build", "krino autofix IMAGE --candidate NEW_IMAGE --containerfile PATH compares the two and proposes the change"}}
		if patch == nil {
			rebuild.What += " " + whyNoPatch(a, fs)
		}
		out = append(out, rebuild)
		if move := moveRelease(a, osName); move != nil {
			out = append(out, *move)
		}

	default:
		opts := libraryOptions(act, a, fs)
		// A library the image's own pip can install is updated the same
		// way an operating system package is: one layer on the image that
		// was scanned, and a scan of the result to prove it.
		if patch = libraryPatch(act, a, fs); patch != nil && len(opts) > 0 {
			name := patch.Packages[0]
			// The option it carries out: the whole fix, or the step that
			// stays on the version line in use.
			of := opts[0]
			for _, o := range opts {
				if o.Kind == "update_within" {
					of = o
				}
			}
			some := ""
			if of.Partial {
				some = fmt.Sprintf(" That closes %d of the %d vulnerabilities in it. The rest need a new major version.", len(patch.Closes), len(act.CVEs))
			}
			in := FixOption{Kind: "update_in_place", Disruption: of.Disruption, Fixes: true, Playbook: true, Partial: of.Partial,
				Title: fmt.Sprintf("Install %s %s in the image you already have", name, patch.Versions[name]),
				What: fmt.Sprintf("Adds one layer on top of the exact image that was scanned, in which %s installs %s %s.%s Krino then scans the result and keeps it only if those vulnerabilities are gone. This changes a library the application uses, so give the playbook a command that exercises the application (krino_smoke_test) and it will run that too.",
					patch.Tool, name, patch.Versions[name], some),
				Risk:  of.Risk,
				Lasts: "Until the image is next built from its dependency file, which would bring the old version back. Change the dependency file as well, so the fix stays: krino fix-libraries does that.",
				Needs: []string{"Podman, run as your normal user. If Podman needs escalated privileges on your machine, the playbook can use become for those steps when you allow it", "Access to the Python package index from where you build"}}
			opts = append([]FixOption{in}, opts...)
		} else {
			patch = nil
		}
		out = append(out, opts...)
	}

	// Cover while the fix is prepared, for anything urgent. It never
	// replaces the fix and never ranks above one.
	if lead != nil && lead.Until != "" && (lead.Bucket == FixNow || lead.Bucket == FixSoon) && !hasKind(out, "contain") {
		out = append(out, containOption(lead))
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Fixes != out[j].Fixes {
			return out[i].Fixes
		}
		return out[i].Disruption.rank() < out[j].Disruption.rank()
	})
	recommended := false
	for i := range out {
		out[i].Rank, out[i].DisruptionLabel = i+1, out[i].Disruption.Label()
		if !recommended && out[i].Fixes && !out[i].Unconfirmed && !out[i].Partial {
			out[i].Recommended, recommended = true, true
		}
	}
	return out, patch
}

func hasKind(in []FixOption, kind string) bool {
	for _, o := range in {
		if o.Kind == kind {
			return true
		}
	}
	return false
}

func containOption(lead *Vuln) FixOption {
	return FixOption{Kind: "contain", Title: "Reduce the exposure until it is fixed", Disruption: DisruptSettings,
		What:  lead.Until + " This lowers the risk. It does not remove the vulnerable software, so it is cover while the fix is prepared, not instead of it.",
		Lasts: "Only while the settings stay in place."}
}

func osPackages(fs []finding.Finding) bool {
	for _, f := range fs {
		if f.Package == nil {
			return false
		}
		switch f.Package.Type {
		case "rpm", "deb", "apk":
		default:
			return false
		}
	}
	return len(fs) > 0
}

// managers maps a package type to the tools that can update it, in the
// order to prefer them, each with the names Krino records it under.
var managers = map[string][]struct {
	m     verify.Manager
	found []string
}{
	"rpm": {{verify.ManagerDNF, []string{"dnf"}}, {verify.ManagerMicroDNF, []string{"microdnf"}}, {verify.ManagerYUM, []string{"yum"}}},
	"deb": {{verify.ManagerAPT, []string{"apt-get", "apt"}}},
	"apk": {{verify.ManagerAPK, []string{"apk"}}},
}

func managerIn(a *asset.Asset, pkgType string) (verify.Manager, bool) {
	if a == nil || a.Facts == nil {
		return "", false
	}
	for _, c := range managers[pkgType] {
		for _, have := range a.Facts.PackageManagers {
			for _, name := range c.found {
				if have == name || strings.HasSuffix(have, "/"+name) {
					return c.m, true
				}
			}
		}
	}
	return "", false
}

// patchFor works out the in-place package update for an action, or returns
// nil when there is no safe one to offer. Everything that will end up in a
// build file is checked here: a name that is not a plain package name, or an
// image reference that is not a plain reference, is left out.
func patchFor(act *plan.Action, a *asset.Asset, fs []finding.Finding, osName string) *Patch {
	if a.Source.Digest == "" || a.Source.Reference == "" {
		return nil
	}
	if _, local := collect.ArchivePath(a.Source.Reference); local {
		return nil
	}
	if verify.ValidateImageRef(a.Source.Reference) != nil || !strings.HasPrefix(a.Source.Digest, "sha256:") {
		return nil
	}
	m, ok := managerIn(a, fs[0].Package.Type)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	var pkgs []string
	for _, f := range fs {
		if f.FixedVersion == "" || seen[f.Package.Name] {
			continue
		}
		if verify.ValidatePackage(m, f.Package.Name, "1") != nil {
			continue
		}
		seen[f.Package.Name] = true
		pkgs = append(pkgs, f.Package.Name)
	}
	if len(pkgs) == 0 {
		return nil
	}
	sort.Strings(pkgs)
	p := &Patch{Image: a.Source.Reference, Digest: a.Source.Digest, OS: osName, Manager: string(m), Packages: pkgs}
	switch a.User {
	case "", "0", "root", "0:0", "root:root":
	default:
		if verify.ValidateUser(a.User) != nil {
			return nil
		}
		p.User = a.User
	}
	for _, id := range act.CVEs {
		if verify.ValidateFindingID(id) == nil {
			p.Closes = append(p.Closes, id)
		}
	}
	return p
}

func whyNoPatch(a *asset.Asset, fs []finding.Finding) string {
	if _, local := collect.ArchivePath(a.Source.Reference); local {
		return "Updating the packages in place is not offered for an image read from a file: rebuild it where it was built."
	}
	if _, ok := managerIn(a, fs[0].Package.Type); !ok {
		return "This image has no package manager in it, so its packages cannot be updated in place: a rebuild is the smallest change there is."
	}
	return ""
}

// moveRelease is offered only when staying on the current release is no
// longer an option. A supported release is never a reason to move.
func moveRelease(a *asset.Asset, osName string) *FixOption {
	for _, l := range a.Lifecycle {
		// A language runtime past its support is its own matter, said
		// with the supply-chain notes. This is about the operating system.
		if l.Supported || !l.OS() {
			continue
		}
		to := "a supported release"
		if l.Latest != "" {
			to = "a supported release (the latest is " + l.Latest + ")"
		}
		return &FixOption{Kind: "move_release", Disruption: DisruptLarge, Fixes: true,
			Title: "Move to " + to,
			What:  strings.TrimSpace(l.Detail) + ". Security fixes have stopped for " + osName + ", so new vulnerabilities in it will not be fixed where you are. The updates above still close what has a fix today.",
			Risk:  "Higher. A new release changes library versions and defaults. Plan it and test it as a migration, not as a patch.",
			Lasts: "For as long as the new release is supported.",
			Needs: []string{"The application's build, and time to test it on the new release"}}
	}
	return nil
}

func highestFix(fs []finding.Finding) (finding.Finding, bool) { return remediate.HighestFix(fs) }

// libraryPatch works out the in-place update of one Python library, or
// returns nil when there is none to offer: no pip in the image, an image
// that cannot be named exactly, or a step to a new major version, which is
// a migration for a person to plan and not a patch for a playbook to apply.
func libraryPatch(act *plan.Action, a *asset.Asset, fs []finding.Finding) *Patch {
	if a == nil || a.Kind != asset.KindContainerImage || a.Source.Digest == "" || a.Source.Reference == "" || a.Facts == nil {
		return nil
	}
	if _, local := collect.ArchivePath(a.Source.Reference); local {
		return nil
	}
	if verify.ValidateImageRef(a.Source.Reference) != nil || !strings.HasPrefix(a.Source.Digest, "sha256:") {
		return nil
	}
	lead, ok := highestFix(fs)
	if !ok {
		return nil
	}
	for _, f := range fs {
		if f.Package == nil || f.Package.Type != "python" || f.Package.Name != lead.Package.Name || f.Package.Version != lead.Package.Version {
			return nil
		}
	}
	name, to := lead.Package.Name, lead.FixedVersion
	closes := map[string]bool{}
	if d := semverDelta(lead.Package.Version, to); d != remediate.DeltaPatch && d != remediate.DeltaMinor {
		// The whole fix is a new major version. What a playbook can do is
		// the step that stays on the line in use, if there is one.
		w, ids, ok := withinLine(fs)
		if !ok {
			return nil
		}
		to = w
		for _, id := range ids {
			closes[id] = true
		}
	}
	if verify.ValidatePackage(verify.ManagerPip, name, to) != nil {
		return nil
	}
	tool := pipFor(a, lead.Package.PackageID)
	if tool == "" {
		return nil
	}
	p := &Patch{Image: a.Source.Reference, Digest: a.Source.Digest, OS: "Python", Manager: string(verify.ManagerPip), Tool: tool,
		Packages: []string{name}, Versions: map[string]string{name: to}}
	switch a.User {
	case "", "0", "root", "0:0", "root:root":
	default:
		if verify.ValidateUser(a.User) != nil {
			return nil
		}
		p.User = a.User
	}
	for _, id := range act.CVEs {
		if verify.ValidateFindingID(id) == nil && (len(closes) == 0 || closes[id]) {
			p.Closes = append(p.Closes, id)
		}
	}
	if len(p.Closes) == 0 {
		return nil
	}
	return p
}

// pipFor finds the pip that manages a Python library: the one in the bin
// directory beside the site-packages directory the library is in. A
// library in /opt/venv/lib/python3.12/site-packages is managed by
// /opt/venv/bin/pip, and no other pip in the image will change it.
func pipFor(a *asset.Asset, packageID string) string {
	have := map[string]bool{}
	for _, m := range a.Facts.PackageManagers {
		have[m] = true
	}
	for _, p := range a.Packages {
		if p.ID != packageID {
			continue
		}
		for _, loc := range p.Locations {
			loc = "/" + strings.TrimPrefix(loc, "/")
			i := strings.Index(loc, "/lib/python")
			j := strings.Index(loc, "/lib64/python")
			if i < 0 || j >= 0 && j < i {
				i = j
			}
			if i < 0 || !strings.Contains(loc[i:], "-packages/") {
				continue
			}
			for _, name := range []string{"pip", "pip3"} {
				if tool := loc[:i] + "/bin/" + name; have[tool] && pipPath.MatchString(tool) {
					return tool
				}
			}
		}
	}
	return ""
}

// pipPath is what a pip's path may look like to be written into a build
// file.
var pipPath = regexp.MustCompile(`^(/[A-Za-z0-9][A-Za-z0-9._-]*){1,12}/bin/pip3?$`)

// countFixable counts the findings that have a fixed version.
func countFixable(fs []finding.Finding) int {
	n := 0
	for _, f := range fs {
		if f.Package != nil && f.FixedVersion != "" {
			n++
		}
	}
	return n
}

func withinLine(fs []finding.Finding) (string, []string, bool) { return remediate.WithinLine(fs) }

// libraryOptions covers a package that the application's own build pulls
// in: a language library or a Go module.
func libraryOptions(act *plan.Action, a *asset.Asset, fs []finding.Finding) []FixOption {
	if len(fs) == 0 {
		return nil
	}
	// One library can have several vulnerabilities, each fixed in a
	// different version. The version to move to is the highest of them:
	// anything lower leaves one open.
	lead, ok := highestFix(fs)
	if !ok {
		return nil
	}
	name, from, to := lead.Package.Name, lead.Package.Version, lead.FixedVersion
	delta := semverDelta(from, to)

	// The verdict on how likely the change is to break something comes from
	// the same rules the rest of Krino uses. Missing evidence is "unknown",
	// never "low".
	risk := ""
	for _, o := range remediate.Plan(lead, a, remediate.Candidate{Version: to, SemverDelta: delta}, remediate.Usage{}) {
		if o.Kind == remediate.KindPackageUpgrade || o.Kind == remediate.KindBaseImage {
			risk = riskWords(o.Risk, delta)
			break
		}
	}

	up := FixOption{Kind: "update_library", Fixes: true, Lasts: "For good.",
		Title: fmt.Sprintf("Update %s from %s to %s", name, from, to),
		Risk:  risk,
		Needs: []string{"The application's source and its dependency file. krino fix-libraries changes the version there, or proposes it as a pull request", "A rebuild and the application's tests"}}
	switch delta {
	case remediate.DeltaPatch:
		up.Disruption = DisruptSmallest
		up.What = "A patch release: the smallest step the project publishes. It is meant to change fixes only, not how the library is used."
	case remediate.DeltaMinor:
		up.Disruption = DisruptSmall
		up.What = "A minor release within the same major version. New features may be added; existing ones are meant to keep working."
	case remediate.DeltaMajor:
		up.Disruption = DisruptLarge
		up.What = fmt.Sprintf("A new major version. Projects use a major version to make changes that are not compatible, so code that uses %s may need changing.", name)
	default:
		up.Disruption = DisruptSmall
		up.What = "Krino could not tell from the version numbers how big a step this is. Read the project's release notes before deciding."
	}
	out := []FixOption{up}
	if w, closes, ok := withinLine(fs); ok && delta == remediate.DeltaMajor {
		// Some of the vulnerabilities are fixed without leaving the
		// version line in use. That step is small, and it is offered for
		// what it is: part of the fix.
		d := semverDelta(from, w)
		stay := FixOption{Kind: "update_within", Fixes: true, Partial: true, Disruption: DisruptSmallest,
			Title: fmt.Sprintf("Update %s from %s to %s, staying on %s: closes %d of the %d", name, from, w, majorOf(from), len(closes), countFixable(fs)),
			What: fmt.Sprintf("The smallest step that closes anything. It stays on the version line you already use, so it is meant to change fixes and not how %s is used. The other %s fixed only in a new major version, so %s open until you move.",
				name, plural(countFixable(fs)-len(closes), "vulnerability is", "vulnerabilities are"), map[bool]string{true: "it stays", false: "they stay"}[countFixable(fs)-len(closes) == 1]),
			Lasts: "For the vulnerabilities it closes, for good.",
			Needs: []string{"The application's source and its dependency file. krino fix-libraries changes the version there, or proposes it as a pull request", "A rebuild and the application's tests"}}
		if d == remediate.DeltaMinor {
			stay.Disruption = DisruptSmall
		}
		for _, o := range remediate.Plan(lead, a, remediate.Candidate{Version: w, SemverDelta: d}, remediate.Usage{}) {
			if o.Kind == remediate.KindPackageUpgrade || o.Kind == remediate.KindBaseImage {
				stay.Risk = riskWords(o.Risk, d)
				break
			}
		}
		out = append(out, stay)
	}
	if delta == remediate.DeltaMajor {
		// The fix exists only in a new major version. Staying where you
		// are with the fix carried back is the smaller change, where
		// someone offers it, and Krino cannot yet look that up.
		out = append(out, FixOption{Kind: "backport", Disruption: DisruptSmallest, Fixes: true, Unconfirmed: true,
			Title: fmt.Sprintf("Stay on %s %s and take a build with the fix carried back", name, majorOf(from)),
			What:  fmt.Sprintf("Some vendors publish builds of older versions with security fixes carried back to them, so you get the fix without the new major version: an operating system vendor's own package of %s, or a service such as Red Hat and IBM's Lightwell for Java and Python libraries. Krino cannot check those sources yet, so it does not know whether one exists for this. If your organisation has such a source, look there first.", name),
			Risk:  "Low when it comes from a vendor that supports it: the version you use does not change.",
			Lasts: "For as long as that vendor supports the version.",
			Needs: []string{"A vendor or service that publishes fixed builds of the version you are on"}})
	}
	return out
}

func riskWords(r remediate.Risk, delta remediate.SemverDelta) string {
	switch r {
	case remediate.RiskMechanical:
		return "Very low. The change cannot alter behaviour by how it is built."
	case remediate.RiskLow:
		return "Low. No part of the library's interface is declared as removed."
	case remediate.RiskReview:
		return "Needs review. Parts of the interface changed; whether that matters depends on how your code uses it."
	case remediate.RiskBreaking:
		return "High. A new major version is a declared incompatible change. Expect code changes and plan time to test."
	}
	if delta == "" {
		return "Not known. Krino has no evidence either way, so treat it as needing review."
	}
	return "Not known. Krino has only the version numbers to go on, so treat it as needing review."
}

func deltaRank(d remediate.SemverDelta) int {
	return map[remediate.SemverDelta]int{"": 0, remediate.DeltaPatch: 1, remediate.DeltaMinor: 2, remediate.DeltaMajor: 3}[d]
}

func semverDelta(from, to string) remediate.SemverDelta { return remediate.Delta(from, to) }

func majorOf(v string) string { return remediate.MajorLine(v) }
