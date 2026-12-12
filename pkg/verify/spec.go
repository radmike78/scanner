// Package verify builds a candidate image with a fix applied and runs it, so a
// developer finds out whether the upgrade breaks the application before they
// ship it rather than after.
//
// This is the step that turns "fixable in 3.0.7-19.el9" into something someone
// can act on. The scanner writes the Containerfile, builds the image, starts an
// unprivileged container from it, checks that the package really changed, that
// the application still comes up, and that its behaviour still matches what the
// runtime agent recorded — then says what it found.
//
// Podman only, and deliberately: it needs no daemon and no socket, it runs
// rootless, and a build that works on a laptop works unchanged inside a CI pod
// with no privileged access. Containers built by Docker, containerd or CRI-O
// are still scanned; nothing here needs their tooling to test a fix.
//
// The candidate image contains software that was just changed and is not
// trusted. It runs with every capability dropped, no new privileges, a
// read-only root filesystem, no network unless the test asks for one, no host
// mounts, and hard memory, CPU, PID and wall-clock limits.
package verify

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ChangeKind is how the fix is applied to the image.
type ChangeKind string

const (
	// ChangePackage upgrades a package inside the existing base image. It is
	// what you test before committing to a rebuild.
	ChangePackage ChangeKind = "package"
	// ChangeBaseImage rebuilds on a newer base tag, which is how distro
	// packages are actually fixed in production.
	ChangeBaseImage ChangeKind = "base_image"
)

// Manager is the package manager that applies the change. Getting this wrong
// produces a Containerfile that fails to build, so it is explicit rather than
// guessed from the package type alone.
type Manager string

const (
	ManagerDNF      Manager = "dnf"
	ManagerMicroDNF Manager = "microdnf"
	ManagerYUM      Manager = "yum"
	ManagerAPK      Manager = "apk"
	ManagerAPT      Manager = "apt"
	ManagerPip      Manager = "pip"
	ManagerNPM      Manager = "npm"
	ManagerGem      Manager = "gem"
)

// Change is one modification to make.
type Change struct {
	Kind    ChangeKind `json:"kind"`
	Manager Manager    `json:"manager,omitempty"`
	Package string     `json:"package,omitempty"`
	From    string     `json:"from,omitempty"`
	To      string     `json:"to,omitempty"`
	// NewBaseImage is set for ChangeBaseImage.
	NewBaseImage string `json:"new_base_image,omitempty"`
}

// Spec describes the candidate build and how to exercise it.
type Spec struct {
	// FindingID is carried into image labels and the report so a candidate
	// image is always traceable back to what it was testing.
	FindingID string `json:"finding_id"`
	// BaseImage is the image under test. Pin it by digest: testing a fix
	// against a tag that moved underneath you proves nothing.
	BaseImage string   `json:"base_image"`
	Changes   []Change `json:"changes"`

	// SourceContainerfile is the application's own Containerfile, when the
	// caller has it. A base image swap is only a real test when the
	// application is rebuilt on the new base; without the source, rebuilding
	// "FROM newbase" alone would produce an image with none of the
	// application in it, so the base swap is refused rather than faked.
	SourceContainerfile string `json:"source_containerfile,omitempty"`

	// User is the UID or username the original image runs as, restored after
	// the install layer. Testing as root when production runs as 1001 hides
	// exactly the permission failures worth finding.
	User string `json:"user,omitempty"`

	// SmokeTest runs inside the candidate after start. Without one, this proves
	// the image builds and the entrypoint survives startup — useful, but the
	// report says that is all it proved.
	SmokeTest []string `json:"smoke_test,omitempty"`
	// StartupGrace is how long the entrypoint must stay alive to count as up.
	StartupGrace time.Duration `json:"startup_grace,omitempty"`
	// Network enables a network namespace. Off by default: most smoke tests do
	// not need it, and an untrusted candidate should not reach the network.
	Network bool `json:"network,omitempty"`

	// AllowRootful lets the build run under rootful podman. Off by default:
	// the build executes the image under test, and under rootless podman the
	// root inside that build is the invoking user's own unprivileged account.
	// Under rootful podman it is root on the machine, separated from it only
	// by namespaces. That is a privilege an administrator grants on purpose,
	// never one this tool takes because it happened to be available.
	AllowRootful bool `json:"allow_rootful,omitempty"`
	// Timeout bounds the whole run.
	Timeout time.Duration `json:"timeout,omitempty"`

	// Baseline is what the agent recorded for the current image, used to tell
	// whether the candidate still behaves the same way.
	Baseline *Baseline `json:"baseline,omitempty"`

	// Limits are the container's resource ceilings.
	Limits Limits `json:"limits"`
}

// Limits bound the candidate container.
type Limits struct {
	Memory string `json:"memory"`
	CPUs   string `json:"cpus"`
	PIDs   int    `json:"pids"`
}

// DefaultLimits are deliberately small. A fix test is a smoke test, not a load
// test, and a runaway candidate must not disturb whatever else shares the host.
func DefaultLimits() Limits {
	return Limits{Memory: "1g", CPUs: "1", PIDs: 512}
}

// Baseline is the recorded behaviour of the image being replaced.
type Baseline struct {
	Executables []string `json:"executables,omitempty"`
	Libraries   []string `json:"libraries,omitempty"`
	ListenPorts []int    `json:"listen_ports,omitempty"`
	// WindowHours is how long the baseline was observed. A short window means a
	// match proves less, and the report says so.
	WindowHours float64 `json:"window_hours,omitempty"`
}

// Normalize fills in defaults and returns an error for the fields that have no
// safe default.
func (s *Spec) Normalize() error {
	if s.BaseImage == "" {
		return fmt.Errorf("base image is required")
	}
	if err := ValidateImageRef(s.BaseImage); err != nil {
		return fmt.Errorf("base image: %w", err)
	}
	if s.User != "" {
		// Read from the image's own config, so it is untrusted: a newline in
		// it would otherwise start a new Containerfile instruction.
		if err := ValidateUser(s.User); err != nil {
			return err
		}
	}
	if len(s.Changes) == 0 {
		return fmt.Errorf("no changes to test")
	}
	for i, c := range s.Changes {
		switch c.Kind {
		case ChangeBaseImage:
			if c.NewBaseImage == "" {
				return fmt.Errorf("change %d: new base image is required", i)
			}
			if err := ValidateImageRef(c.NewBaseImage); err != nil {
				return fmt.Errorf("change %d: new base image: %w", i, err)
			}
			if s.SourceContainerfile == "" {
				return fmt.Errorf("change %d: testing a base image swap needs the application's own Containerfile — "+
					"without it the candidate would contain the new base and none of the application; "+
					"pass it, or test the package upgrade against the current image instead", i)
			}
		case ChangePackage:
			if c.Package == "" || c.To == "" {
				return fmt.Errorf("change %d: package and target version are required", i)
			}
			if c.Manager == "" {
				return fmt.Errorf("change %d: package manager is required for %s", i, quoteForError(c.Package))
			}
			if err := ValidatePackage(c.Manager, c.Package, c.To); err != nil {
				return fmt.Errorf("change %d: %w", i, err)
			}
		default:
			return fmt.Errorf("change %d: unknown kind %q", i, c.Kind)
		}
	}
	if s.StartupGrace < 0 || s.Timeout < 0 {
		return fmt.Errorf("startup grace and command timeout must not be negative")
	}
	if s.StartupGrace == 0 {
		s.StartupGrace = 15 * time.Second
	}
	if s.Timeout == 0 {
		s.Timeout = 10 * time.Minute
	}
	if s.Limits == (Limits{}) {
		s.Limits = DefaultLimits()
	}
	if s.FindingID == "" {
		s.FindingID = "unnamed"
	}
	if err := ValidateFindingID(s.FindingID); err != nil {
		return err
	}
	return nil
}

// Tag is the local image name for the candidate.
func (s *Spec) Tag() string {
	return "localhost/krino-fixtest:" + slug(s.FindingID)
}

// Containerfile renders the build. It is deliberately readable and boring: the
// developer is expected to take this file, check it into their repository and
// own it, so it must look like something a person would have written.
func (s *Spec) Containerfile() string {
	var b strings.Builder
	from := s.BaseImage
	var pkgChanges []Change
	var newBase string
	for _, c := range s.Changes {
		if c.Kind == ChangeBaseImage {
			newBase = c.NewBaseImage
			from = c.NewBaseImage
			continue
		}
		pkgChanges = append(pkgChanges, c)
	}

	fmt.Fprintf(&b, "# Generated by Krino to test the fix for %s.\n", s.FindingID)
	fmt.Fprintf(&b, "# Review it, then keep it: this is the change that closes the finding.\n")

	// A base image swap rebuilds the application on the new base, so the
	// application's own Containerfile is the thing being edited — one FROM
	// line, everything else untouched.
	if newBase != "" && s.SourceContainerfile != "" {
		fmt.Fprintf(&b, "# Rebuilt from the application's Containerfile with its base changed to %s.\n\n", newBase)
		b.WriteString(replaceFirstFrom(s.SourceContainerfile, newBase))
		if len(pkgChanges) == 0 {
			return b.String()
		}
		b.WriteString("\n# Additional package pins under test:\n")
		b.WriteString("USER root\n")
		for _, c := range pkgChanges {
			fmt.Fprintf(&b, "RUN %s\n", installCommand(c))
		}
		if s.User != "" {
			fmt.Fprintf(&b, "USER %s\n", s.User)
		}
		return b.String()
	}

	fmt.Fprintf(&b, "FROM %s\n", from)

	if len(pkgChanges) > 0 {
		b.WriteString("\n# The install layer needs root; the original user is restored below.\n")
		b.WriteString("USER root\n")
		for _, c := range pkgChanges {
			fmt.Fprintf(&b, "RUN %s\n", installCommand(c))
		}
	}
	if s.User != "" {
		fmt.Fprintf(&b, "\nUSER %s\n", s.User)
	} else if len(pkgChanges) > 0 {
		b.WriteString("\n# No user recorded for the original image; not leaving the candidate as root.\n")
		b.WriteString("USER 1001\n")
	}

	b.WriteString("\nLABEL krino.dev/fix-test=\"true\" \\\n")
	fmt.Fprintf(&b, "      krino.dev/finding=%q \\\n", s.FindingID)
	fmt.Fprintf(&b, "      krino.dev/base=%q\n", s.BaseImage)
	return b.String()
}

// installCommand is the package manager invocation for one change. Each one
// pins the exact version and cleans its cache, so the candidate differs from
// the original in the package under test and as little else as possible.
//
// Normalize has already refused anything malformed. The values are quoted here
// as well, so this function is safe on its own and never depends on a caller
// having remembered to validate first.
func installCommand(c Change) string {
	if err := ValidatePackage(c.Manager, c.Package, c.To); err != nil {
		// Unreachable through Run, which validates first. Rendering a step
		// that fails loudly is the safe answer for any other caller.
		return "echo " + shellQuote("refused by krino: "+err.Error()) + " && false"
	}
	switch c.Manager {
	case ManagerDNF, ManagerYUM, ManagerMicroDNF:
		bin := string(c.Manager)
		return fmt.Sprintf("%s upgrade -y %s && %s clean all", bin, shellQuote(c.Package+"-"+c.To), bin)
	case ManagerAPK:
		return fmt.Sprintf("apk add --no-cache %s", shellQuote(c.Package+"="+c.To))
	case ManagerAPT:
		return fmt.Sprintf("apt-get update && apt-get install -y --no-install-recommends %s && rm -rf /var/lib/apt/lists/*",
			shellQuote(c.Package+"="+c.To))
	case ManagerPip:
		return fmt.Sprintf("pip install --no-cache-dir --upgrade %s", shellQuote(c.Package+"=="+c.To))
	case ManagerNPM:
		return fmt.Sprintf("npm install --omit=dev %s", shellQuote(c.Package+"@"+c.To))
	case ManagerGem:
		return fmt.Sprintf("gem install %s -v %s", shellQuote(c.Package), shellQuote(c.To))
	}
	return "echo " + shellQuote("unsupported package manager") + " && false"
}

// versionCheck is the command that proves the package actually changed inside
// the candidate. A build that silently resolved to a different version is the
// most common way a fix test lies.
func versionCheck(c Change) []string {
	switch c.Manager {
	case ManagerDNF, ManagerYUM, ManagerMicroDNF:
		format := "%{VERSION}-%{RELEASE}\n"
		if strings.Contains(c.To, ":") {
			format = "%{EPOCHNUM}:" + format
		}
		return []string{"rpm", "-q", "--qf", format, c.Package}
	case ManagerAPK:
		return []string{"apk", "info", "--installed", "-v", c.Package}
	case ManagerAPT:
		return []string{"dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", c.Package}
	case ManagerPip:
		return []string{"pip", "show", c.Package}
	case ManagerNPM:
		return []string{"npm", "ls", "--depth=0", "--json", c.Package}
	case ManagerGem:
		return []string{"gem", "list", "-e", c.Package}
	}
	return nil
}

// RebaseContainerfile swaps the base image in an application's own
// Containerfile, leaving every other instruction alone. It is exported because
// the automated rebuild flow produces the same edit as a reviewable patch.
func RebaseContainerfile(containerfile, newBase string) string {
	return replaceFirstFrom(containerfile, newBase)
}

// replaceFirstFrom swaps the base image in the application's own Containerfile,
// leaving every other line alone. Multi-stage builds keep their later stages:
// only the first FROM is the base under test.
func replaceFirstFrom(containerfile, newBase string) string {
	lines := strings.Split(containerfile, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			continue
		}
		rest := ""
		if idx := strings.Index(strings.ToUpper(trimmed), " AS "); idx >= 0 {
			rest = trimmed[idx:]
		}
		lines[i] = "FROM " + newBase + rest
		break
	}
	out := strings.Join(lines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '.' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 60 {
		out = out[:60]
	}
	if out == "" {
		out = "candidate"
	}
	return out
}

func sortedPorts(in []int) []int {
	out := append([]int(nil), in...)
	sort.Ints(out)
	return out
}
