package report

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
)

// Digest syntax is only a declaration. The offline reader cannot authenticate
// the registry, the contents of a mounted artifact or the running model.
func immutableArtifact(ref string) bool {
	_, digest, ok := strings.Cut(ref, "@sha256:")
	if !ok || !validDigest(digest) {
		return false
	}
	_, err := name.NewDigest(ref)
	return err == nil
}

// Restrict the repository heuristic to explicit namespace/name identifiers on
// a supported server. In particular a local path or arbitrary URL is not a Hub ID.
var hubModel = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*/[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
var commitID = regexp.MustCompile(`^[a-f0-9]{40}$`)

type modelRevision struct {
	commit     string
	unresolved bool
}

func (r *modelRevision) record(value string) {
	// Never select the first or last of conflicting declarations. Separate
	// repositories may legitimately use different commit IDs.
	if !commitID.MatchString(value) || value == strings.Repeat("0", 40) || r.commit != "" && r.commit != value {
		r.unresolved = true
		return
	}
	r.commit = value
}

func (m modelOptions) needsRevision() bool {
	return m.revision.unresolved || m.code.unresolved || m.tokenizer.unresolved ||
		(m.repository && m.revision.commit == "") || (m.tokenizerRepository && m.tokenizer.commit == "")
}

func (m *modelOptions) model(value string) {
	m.path(value)
	switch strings.ToLower(path.Ext(value)) {
	case ".pkl", ".pickle", ".joblib":
		m.pickle = true
	default:
		m.repository = m.repository || hubModel.MatchString(value)
	}
}

func (m *modelOptions) media(value string) {
	if value == "" || strings.HasPrefix(value, "--") {
		return
	}
	m.localMedia = true
	if !path.IsAbs(value) || strings.Contains(value, "$") || len(m.mediaPaths) >= 16 {
		m.incomplete = true
		return
	}
	m.mediaPaths = append(m.mediaPaths, path.Clean(value))
}

// File selection is scoped to the consuming container. Warn about overlap
// even on read-only mounts. An intersection cannot prove a successful read.
func (m modelOptions) boundaries(add addManifestIssue, c manifestContainer, storage manifestStorage, hub, tools bool) {
	const supply = "OWASP LLM03:2025 · Supply Chain"
	if hub && m.needsRevision() {
		add("model-revision", "AI", "review", "Model source may change between starts", "A model or tokenizer repository lacks an explicit revision, or a revision is incomplete or conflicting. A name may resolve to new files. Local resolution is unknown.", "Use one reviewed full commit for each repository. Pin model, tokenizer and custom code separately where supported, or serve a verified offline copy.", "Recreate in isolation. Match loaded files to the approved signed manifest and retest tokenizer compatibility before switching traffic.", supply)
	}
	if m.mutableImage && len(m.paths) > 0 {
		add("model-volume", "AI", "high", "Model path uses an unpinned image volume", "Read-only mounting restricts writes by this process. Recreating the pod could still change model behavior or loader code.", "Pin the volume separately from the container. Retain the approved model and loader as one recovery set.", "Match the mounted file digest and builder to independent provenance. Repeat after pod replacement and test expected output on approved examples.", supply)
	}
	elevated := c.Security.Privileged || slices.Contains(c.Security.Caps.Add, "SYS_ADMIN") || slices.Contains(c.Security.Caps.Add, "ALL")
	overlap := false
	for _, mount := range c.Mounts {
		switch storage.types[mount.Name] {
		case "host":
			elevated = elevated || !mount.ReadOnly
		case "secret", "token":
			if m.localMedia && (!path.IsAbs(mount.Path) || strings.Contains(mount.Path, "$")) {
				m.incomplete = true
				continue
			}
			dir := path.Clean(mount.Path)
			for _, media := range m.mediaPaths {
				overlap = overlap || pathContains(media, dir) || pathContains(dir, media)
			}
		}
	}
	if overlap {
		add("media-credential", "AI", "high", "Local media path overlaps a credential mount", "If the server accepts caller-selected paths, private files may be processed as media. A read-only mount still permits reads when file permissions allow.", "Remove --allowed-local-media-path or use a dedicated directory outside Secret and projected token mounts. Keep credentials out of the media process.", "Use inert fixtures to verify allowed inputs and file boundaries. Confirm the admitted volume layout and inspect redacted logs.", "OWASP LLM02:2025 · Sensitive Information Disclosure")
	}
	if tools && elevated {
		add("tool-isolation", "AI", "high", "Possible tool use with elevated container access", "The same container requests privileged mode, broad kernel permissions or a writable host mount. If tools run there, model-directed actions may affect resources outside their intended scope.", "Move tool execution to an isolated non-root worker. Remove privileged mode, broad capabilities and host mounts. Require a separate policy decision per action.", "Check admitted permissions and stage an allowed action plus a denied one with disposable data. Confirm recovery does not restore elevated access.", "OWASP LLM06:2025 · Excessive Agency · NIST SP 800-53 Rev. 5 AC-6")
	}
}

type traceOptions struct {
	enabled, plainHTTP bool
}

// Only fixed setting names and boolean indicators are retained. A declaration
// cannot establish whether an SDK is installed, a collector is reachable,
// redaction is effective or any request data has left the process.
func (t *traceOptions) observe(key, value string, on bool) {
	switch key {
	case "LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2":
		t.enabled = t.enabled || on
	case "LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT":
		t.plainHTTP = t.plainHTTP || strings.HasPrefix(value, "http://")
	}
}

func (t traceOptions) findings(add addManifestIssue) {
	if !t.enabled {
		return
	}
	add("trace-content", "AI", "review", "AI tracing requested", "If enabled by the application, traces may retain prompts, retrieved records or tool results. Export and redaction are unknown.", "Disable tracing for sensitive traffic or hide inputs and outputs before collection. Restrict access, tenant scope and retention.", "Use dummy requests to check stored traces, metadata and error paths. Verify deletion and tenant isolation.", "OWASP LLM02:2025 · Sensitive Information Disclosure")
	if t.plainHTTP {
		add("trace-transport", "Application", "high", "Tracing endpoint configured with HTTP", "If used without a separate protected channel, trace content or credentials may travel without encryption.", "Use a reviewed HTTPS endpoint with certificate verification or disable export until the channel is protected.", "Inspect effective SDK and proxy settings. Confirm an untrusted collector fails closed in staging.", "OWASP Top 10:2021 A02 · Cryptographic Failures")
	}
}
