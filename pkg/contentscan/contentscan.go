// Package contentscan looks inside the files of an image for two things a
// version check never finds: credentials somebody left behind, and the
// usual signs that something was put there to do harm.
//
// A credential in an image is readable by everyone who can pull the image,
// and it stays in the layer it was added in even when a later layer deletes
// the file. Finding one is a fact about the image. Whether it still opens
// anything is a question for whoever issued it, so the advice is always the
// same: assume it is known, and replace it.
//
// What is found is described by where it is and what kind of thing it is.
// The value itself is never kept, printed or hashed.
//
// The signs of harm are narrower than the word malware suggests. This is
// not an antivirus: it does not know the bytes of any particular program.
// It recognises a short list of things that have no ordinary reason to be
// in an image, such as a mining pool's address or a command that hands a
// shell to another machine, and says a person should look.
package contentscan

import (
	"bytes"
	"math"
	"path"
	"regexp"
	"strings"
)

// Kind is which of the two things a hit is.
type Kind string

const (
	Secret     Kind = "secret"
	Suspicious Kind = "suspicious"
)

// Confidence says how sure the rule is.
type Confidence string

const (
	// Confirmed is a value in a form only one kind of credential has, such
	// as a private key or a provider's token with its own prefix.
	Confirmed Confidence = "confirmed"
	// Likely is something that reads like a password in a settings file.
	// Some of these will be examples and defaults.
	Likely Confidence = "likely"
)

// Hit is one thing found in one place.
type Hit struct {
	Kind Kind `json:"kind"`
	// Rule is a short, stable name for what was matched.
	Rule string `json:"rule"`
	// What says what it is, in words: "a GitHub access token".
	What string `json:"what"`
	// Path is the file it is in, or a phrase such as "the image's
	// environment" for somewhere that is not a file.
	Path string `json:"path"`
	// Line is the line in the file, from 1; 0 when there is no file.
	Line int `json:"line,omitempty"`
	// Name is what the value was given to, when there was a name:
	// DATABASE_PASSWORD. Never the value.
	Name       string     `json:"name,omitempty"`
	Confidence Confidence `json:"confidence"`
	// Buried is set when a later layer removed or replaced the file. The
	// image no longer shows it, and anyone who pulls the image can still
	// read it.
	Buried bool `json:"removed_in_a_later_layer,omitempty"`
}

// MaxBytes is the largest file that is read. Credentials are in small
// files; a large one is data.
const MaxBytes = 1 << 20

// skipped are places whose files came with the operating system or with a
// library, in their thousands. Example keys and test fixtures live there,
// and a credential of the image's own does not.
var skipped = []string{
	"usr/share/", "usr/lib/", "usr/lib64/", "usr/libexec/", "usr/include/", "lib/", "lib64/",
	"proc/", "sys/", "dev/", "var/lib/dpkg/", "var/lib/rpm/", "var/lib/apt/", "var/cache/", "var/log/",
	"etc/ssl/certs/", "etc/pki/ca-trust/", "etc/pki/tls/certs/", "etc/ca-certificates/", "usr/local/share/ca-certificates/",
	"etc/alternatives/", "etc/selinux/", "etc/fonts/", "etc/X11/",
}

// vendored are directory names that mark other people's code, wherever
// they appear.
var vendored = []string{
	"/node_modules/", "/site-packages/", "/dist-packages/", "/vendor/", "/.git/objects/", "/gems/", "/.cargo/registry/",
	"/test/", "/tests/", "/testdata/", "/fixtures/", "/examples/", "/__pycache__/", "/doc/", "/docs/",
}

// always are files worth reading wherever they are: their names say they
// hold a credential.
var always = map[string]bool{
	".env": true, ".npmrc": true, ".pypirc": true, ".netrc": true, ".git-credentials": true, ".dockercfg": true,
	".htpasswd": true, ".pgpass": true, ".my.cnf": true, ".boto": true, ".s3cfg": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	"credentials": true, "credentials.json": true, "kubeconfig": true, "service-account.json": true, "secrets.yaml": true, "secrets.yml": true, "secrets.json": true,
	"wp-config.php": true, "terraform.tfstate": true, "terraform.tfvars": true,
}

// texty are the endings of files that hold settings or scripts.
var texty = map[string]bool{
	".env": true, ".properties": true, ".yml": true, ".yaml": true, ".json": true, ".ini": true, ".conf": true, ".cnf": true, ".cfg": true, ".config": true,
	".toml": true, ".tfvars": true, ".tfstate": true, ".sh": true, ".bash": true, ".xml": true, ".php": true, ".py": true, ".js": true, ".ts": true, ".rb": true,
	".pem": true, ".key": true, ".p8": true, ".ppk": true, ".txt": true, ".sql": true, ".cron": true, ".service": true,
}

// Wanted reports whether a file should be read. p is the path inside the
// image, without a leading slash.
func Wanted(p string, size int64) bool {
	if size <= 0 || size > MaxBytes {
		return false
	}
	base := path.Base(p)
	if always[base] || strings.HasPrefix(base, ".env.") {
		return !inside(p, "/node_modules/", "/site-packages/", "/dist-packages/")
	}
	for _, s := range skipped {
		if strings.HasPrefix(p, s) {
			return false
		}
	}
	if inside(p, vendored...) {
		return false
	}
	ext := strings.ToLower(path.Ext(base))
	switch {
	case texty[ext]:
		return true
	case ext == "" && size <= 64<<10:
		// Scripts and settings without an ending: entrypoints, crontabs,
		// profile files, Dockerfiles left in the image.
		return true
	}
	return false
}

func inside(p string, dirs ...string) bool {
	q := "/" + p
	for _, d := range dirs {
		if strings.Contains(q, d) {
			return true
		}
	}
	return false
}

type rule struct {
	kind Kind
	name string
	what string
	conf Confidence
	re   *regexp.Regexp
	// group is the part of the match that is the value, for rules that
	// judge it; 0 for rules whose whole form is the evidence.
	group int
	// keep can turn a match down after looking at it.
	keep func(value string) bool
	// only limits a rule to files it makes sense in.
	only func(p string) bool
}

// need gives each rule, by its place in the list, pieces of plain text one
// of which a line must hold for the rule to match it. Looking for them
// first is what keeps a scan fast: almost no line holds any, and the
// pattern is never run. Each must be something the pattern cannot match
// without. fold means the pattern ignores case, and the pieces are written
// in lower case.
var need = [...]struct {
	any  []string
	fold bool
}{
	{[]string{"PRIVATE KEY"}, false},
	{[]string{"PuTTY-User-Key-File-"}, false},
	{[]string{"AKIA", "ASIA", "AIDA", "AROA"}, false},
	{[]string{"secret"}, true},
	{[]string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, false},
	{[]string{"glpat-", "gldt-", "glrt-", "glptt-"}, false},
	{[]string{"xox"}, false},
	{[]string{"hooks.slack.com/services/"}, false},
	{[]string{"sk_live_", "rk_live_"}, false},
	{[]string{"AIza"}, false},
	{[]string{`"service_account"`}, false},
	{[]string{"npm_", ":_authToken"}, false},
	{[]string{"pypi-AgEIcHlwaS5vcmc"}, false},
	{[]string{"SG."}, false},
	{[]string{"sk-ant-"}, false},
	{[]string{"T3BlbkFJ"}, false},
	{[]string{"hf_"}, false},
	{[]string{"AccountKey="}, false},
	{[]string{`"auth"`}, false},
	{[]string{"://"}, false},
	{[]string{"://"}, false},
	{[]string{"password"}, true},
	{[]string{"password", "passwd", "pwd", "secret", "key", "token"}, true},
	{[]string{"define("}, true},
	{[]string{"stratum"}, true},
	{[]string{"/dev/tcp/", "/dev/udp/", "/bin/", "exec:"}, false},
	{[]string{"$_"}, false},
	{[]string{"curl", "wget"}, false},
	{[]string{"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"}, false},
}

func init() {
	if len(need) != len(rules) {
		panic("contentscan: every rule needs its pieces of plain text, and need has a different number of entries")
	}
	for i := range rules {
		armed = append(armed, armedRule{&rules[i], need[i].any, need[i].fold})
	}
}

// armedRule is a rule with its pieces of plain text.
type armedRule struct {
	*rule
	any  []string
	fold bool
}

var armed []armedRule

// The forms below are each provider's own published format. A rule is here
// only when the form is distinctive enough that a match is not a guess.
var rules = []rule{
	{Secret, "private-key", "a private key", Confirmed, regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----(?:\s*$|(?:\\r)?\\n[A-Za-z0-9+/=]{16})`), 0, nil, nil},
	{Secret, "putty-private-key", "a PuTTY private key", Confirmed, regexp.MustCompile(`PuTTY-User-Key-File-[23]:`), 0, nil, nil},
	{Secret, "aws-access-key", "an AWS access key", Confirmed, regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`), 0, notExample, nil},
	{Secret, "aws-secret-key", "an AWS secret access key", Confirmed, regexp.MustCompile(`(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})\b`), 1, notExample, nil},
	{Secret, "github-token", "a GitHub access token", Confirmed, regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`), 0, nil, nil},
	{Secret, "gitlab-token", "a GitLab access token", Confirmed, regexp.MustCompile(`\bgl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}`), 0, nil, nil},
	{Secret, "slack-token", "a Slack token", Confirmed, regexp.MustCompile(`\bxox[abeoprs]-[0-9A-Za-z-]{20,}`), 0, nil, nil},
	{Secret, "slack-webhook", "a Slack webhook address", Confirmed, regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}`), 0, nil, nil},
	{Secret, "stripe-key", "a Stripe live secret key", Confirmed, regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}`), 0, nil, nil},
	{Secret, "google-api-key", "a Google API key", Confirmed, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), 0, nil, nil},
	{Secret, "google-service-account", "a Google service account key file", Confirmed, regexp.MustCompile(`"type"\s*:\s*"service_account"`), 0, nil, func(p string) bool { return strings.HasSuffix(p, ".json") }},
	{Secret, "npm-token", "an npm access token", Confirmed, regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b|:_authToken\s*=\s*[A-Za-z0-9_-]{20,}`), 0, nil, nil},
	{Secret, "pypi-token", "a PyPI upload token", Confirmed, regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}`), 0, nil, nil},
	{Secret, "sendgrid-key", "a SendGrid API key", Confirmed, regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`), 0, nil, nil},
	{Secret, "anthropic-key", "an Anthropic API key", Confirmed, regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{32,}`), 0, nil, nil},
	{Secret, "openai-key", "an OpenAI API key", Confirmed, regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}`), 0, nil, nil},
	{Secret, "huggingface-token", "a Hugging Face access token", Confirmed, regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}\b`), 0, nil, nil},
	{Secret, "azure-storage-key", "an Azure storage account key", Confirmed, regexp.MustCompile(`AccountKey=[A-Za-z0-9+/]{80,}={0,2}`), 0, nil, nil},
	{Secret, "docker-registry-login", "a saved registry login", Confirmed, regexp.MustCompile(`"auth"\s*:\s*"([A-Za-z0-9+/]{12,}={0,2})"`), 1, nil, func(p string) bool {
		b := path.Base(p)
		return b == "config.json" && strings.Contains(p, ".docker") || b == ".dockercfg"
	}},
	{Secret, "git-credentials", "a saved Git login", Confirmed, regexp.MustCompile(`^https?://[^\s:@]+:[^\s@]+@`), 0, nil, func(p string) bool { return path.Base(p) == ".git-credentials" }},
	{Secret, "address-with-password", "an address with a password in it", Confirmed, regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|https?|ftp|sftp|ssh)://[^\s:/@"']{1,64}:([^\s@/"']{4,128})@[A-Za-z0-9.-]+`), 1, realPassword, nil},
	{Secret, "netrc-password", "a saved login", Confirmed, regexp.MustCompile(`(?i)\bpassword\s+(\S{4,})`), 1, realPassword, func(p string) bool { return path.Base(p) == ".netrc" }},
	{Secret, "password-in-settings", "what looks like a password or key in a settings file", Likely,
		regexp.MustCompile(`(?i)(?:^|[\s"'{,;$])((?:[a-z0-9_.-]*[_.-])?(?:password|passwd|pwd|secret|secret[_-]?key|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key|token)(?:[_.-][a-z0-9_.-]*)?)["']?\s*[:=]\s*["']?([^\s"'#;,]{8,200})`), 2, strongValue, settingsFile},
	// The form PHP applications use: define( 'DB_PASSWORD', '...' ).
	{Secret, "password-in-settings", "what looks like a password or key in a settings file", Likely,
		regexp.MustCompile(`(?i)\bdefine\(\s*["']([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|AUTH_KEY|SALT)[A-Z0-9_]*)["']\s*,\s*["']([^"']{8,200})["']`), 2, strongValue, settingsFile},

	{Suspicious, "mining-pool", "the address of a cryptocurrency mining pool", Confirmed, regexp.MustCompile(`(?i)\bstratum(?:\+tcp|\+ssl|\+tls|2\+tcp)?://[a-z0-9.-]+:\d+`), 0, nil, nil},
	{Suspicious, "reverse-shell", "a command that hands a shell to another machine", Confirmed, regexp.MustCompile(`(?:bash|sh)\s+-i\s+[>&\s0-9]*/dev/(?:tcp|udp)/[0-9A-Za-z.-]+/\d+|\bnc(?:at)?\b[^\n]{0,40}\s-e\s+/bin/(?:ba)?sh|\bsocat\b[^\n]{0,80}exec:[^\n]{0,20}(?:ba)?sh[^\n]{0,40}tcp`), 0, nil, nil},
	{Suspicious, "web-shell", "code that runs whatever a web request sends", Confirmed, regexp.MustCompile(`(?i)(?:eval|assert|system|passthru|shell_exec)\s*\(\s*(?:base64_decode\s*\(\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\b`), 0, nil, func(p string) bool { return strings.HasSuffix(strings.ToLower(p), ".php") }},
	{Suspicious, "download-and-run-at-start", "a start-up file that downloads a program and runs it", Likely, regexp.MustCompile(`(?:curl|wget)\b[^\n|;&]{0,200}https?://[^\s|;&]+[^\n|]{0,40}\|\s*(?:sudo\s+)?(?:ba)?sh\b`), 0, nil, startupFile},
	{Suspicious, "test-virus", "the standard antivirus test file", Confirmed, regexp.MustCompile(`X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*`), 0, nil, nil},
}

// names are files whose name alone is the sign.
var names = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?:^|/)(?:xmrig|xmr-stak|minerd|cpuminer|kinsing|kdevtmpfsi|kthreaddi|sysrv|ddgs\.\d+)(?:-[0-9][0-9.]*)?$`), "a program with the name of a known cryptocurrency miner or the malware that installs one"},
}

// Name reports whether a path's name alone is a sign of harm.
func Name(p string) (Hit, bool) {
	for _, n := range names {
		if n.re.MatchString(strings.ToLower(p)) {
			return Hit{Kind: Suspicious, Rule: "known-bad-name", What: n.what, Path: p, Confidence: Likely}, true
		}
	}
	// A library every program is made to load is how a rootkit hides.
	if p == "etc/ld.so.preload" {
		return Hit{Kind: Suspicious, Rule: "preload-everywhere", What: "a setting that makes every program load an extra library", Path: p, Confidence: Likely}, true
	}
	return Hit{}, false
}

// Scan looks through one file. It returns at most a handful of hits per
// rule, since a file with one key in it often has several.
func Scan(p string, data []byte) []Hit {
	if len(data) == 0 {
		return nil
	}
	// A file of something other than text has nothing to read line by line.
	// Keys in binary containers are another tool's work.
	if i := bytes.IndexByte(data[:min(len(data), 4096)], 0); i >= 0 {
		return nil
	}
	if p == "etc/ld.so.preload" && len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	var out []Hit
	per := map[string]int{}
	type place struct {
		line int
		kind Kind
	}
	seen := map[place]bool{}
	// Which rules can match anything in this file at all. For nearly
	// every file the answer is none, and the file is done.
	ascii := true
	for _, c := range data {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	// A pattern that ignores case also takes letters from outside the
	// basic alphabet for some of ours: a long s for an s, a Kelvin sign
	// for a k. Lower-casing the plain letters would miss those, so in a
	// file with such bytes the rules that ignore case are always run.
	var lower []byte
	var active []*armedRule
	for i := range armed {
		r := &armed[i]
		if r.only != nil && !r.only(p) {
			continue
		}
		hay := data
		if r.fold {
			if !ascii {
				active = append(active, r)
				continue
			}
			if lower == nil {
				lower = lowerASCII(data)
			}
			hay = lower
		}
		if holdsAny(hay, r.any) {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return nil
	}
	for li, at := 0, 0; at <= len(data); li++ {
		end := bytes.IndexByte(data[at:], '\n')
		if end < 0 {
			end = len(data)
		} else {
			end += at
		}
		from, to := at, min(end, at+4096)
		at = end + 1
		line := data[from:to]
		text := ""
		for _, r := range active {
			if per[r.name] >= 5 {
				continue
			}
			if r.fold {
				if ascii && !holdsAny(lower[from:to], r.any) {
					continue
				}
			} else if !holdsAny(line, r.any) {
				continue
			}
			if text == "" {
				text = string(line)
			}
			m := r.re.FindStringSubmatch(text)
			if m == nil {
				continue
			}
			if r.keep != nil && !r.keep(m[r.group]) {
				continue
			}
			h := Hit{Kind: r.kind, Rule: r.name, What: r.what, Path: p, Line: li + 1, Confidence: r.conf}
			switch r.name {
			case "password-in-settings":
				// A line that is a comment sets nothing: it is where
				// settings files keep their examples.
				if comment(text) {
					continue
				}
				h.Name = clipName(m[1])
			case "address-with-password":
				if comment(text) || exampleAddress.MatchString(m[0]) {
					continue
				}
			case "private-key":
				// The key Debian makes for a test certificate when a
				// package is installed. It is a real key and the same in
				// every copy of the image, but it is nobody's login.
				if strings.Contains(p, "snakeoil") {
					h.Confidence = Likely
				}
			}
			// One line is one thing, even when two rules see it. The
			// rules are in order, the most particular first.
			key := place{li, r.kind}
			if seen[key] {
				continue
			}
			seen[key] = true
			per[r.name]++
			out = append(out, h)
		}
	}
	return out
}

func holdsAny(hay []byte, pieces []string) bool {
	for _, piece := range pieces {
		if bytes.Contains(hay, []byte(piece)) {
			return true
		}
	}
	return false
}

// lowerASCII lower-cases the plain letters and leaves every other byte,
// so that a place in the copy is the same place in the original.
func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// Value looks at one named value that is not in a file: a variable in the
// image's environment, or a build argument recorded in its history. where
// is the phrase used for Path.
func Value(where, name, value string) []Hit {
	var out []Hit
	for _, r := range rules {
		if r.kind != Secret || r.only != nil || r.name == "password-in-settings" {
			continue
		}
		m := r.re.FindStringSubmatch(value)
		if m == nil || r.keep != nil && !r.keep(m[r.group]) {
			continue
		}
		return []Hit{{Kind: Secret, Rule: r.name, What: r.what, Path: where, Name: clipName(name), Confidence: r.conf}}
	}
	if secretName.MatchString(name) && strongValue(value) {
		out = append(out, Hit{Kind: Secret, Rule: "password-in-environment", What: "what looks like a password or key", Path: where, Name: clipName(name), Confidence: Likely})
	}
	return out
}

var secretName = regexp.MustCompile(`(?i)(?:^|_)(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|credentials?)(?:_|$)`)

func clipName(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// comment reports whether a line is a comment in the usual ways settings
// files and source files write one.
func comment(line string) bool {
	t := strings.TrimLeft(line, " \t")
	for _, lead := range []string{"#", ";", "//", "/*", "*", "<!--", "--", "REM ", "rem "} {
		if strings.HasPrefix(t, lead) {
			return true
		}
	}
	return false
}

// exampleAddress matches addresses that documentation uses.
var exampleAddress = regexp.MustCompile(`(?i)://(?:user(?:name)?|foo|me|login|name)(?::|@)|@(?:[a-z0-9.-]*\.)?(?:example\.(?:com|org|net)|example|host(?:name)?|server|domain\.com|site\.com)$`)

// stand-ins are words that mark a value as a place for one, wherever they
// appear in it; plain are values that are one only when that is all there is.
var (
	standIns = []string{"example", "sample", "changeme", "change_me", "change-me", "placeholder", "dummy", "redacted", "xxxx", "your_", "your-", "your ", "_here", "-here", "insert", "todo", "replace"}
	plain    = []string{"password", "passwd", "pass", "secret", "test", "none", "null", "undefined", "1234", "0000", "abcd", "admin", "root", "default"}
)

// notExample turns down the values documentation uses.
func notExample(v string) bool {
	l := strings.ToLower(v)
	return !strings.Contains(l, "example") && !strings.HasSuffix(v, "EXAMPLE") && !strings.Contains(l, "xxxx") && !strings.Contains(v, "0000000000")
}

// realPassword turns down what stands in for a password without being one.
func realPassword(v string) bool {
	if v == "" || strings.ContainsAny(v, "${}<>%") || strings.HasPrefix(v, "$") {
		return false // a variable, filled in somewhere else
	}
	l := strings.ToLower(v)
	for _, e := range standIns {
		if strings.Contains(l, e) {
			return false
		}
	}
	for _, e := range plain {
		if l == e || strings.HasPrefix(l, e) && len(l) < len(e)+4 {
			return false
		}
	}
	return strings.Trim(l, l[:1]) != "" // not one character repeated
}

// strongValue is realPassword for a value with no form of its own: it also
// has to look made up by a machine, or at least not like a word.
func strongValue(v string) bool {
	if !realPassword(v) || strings.Contains(v, "/") && !strings.ContainsAny(v, "+=") && strings.Count(v, "/") > 1 {
		return false // a path
	}
	if strings.HasPrefix(v, ":") || strings.ContainsAny(v, "()[]") || strings.Contains(v, "::") || strings.Contains(v, "->") || strings.Contains(v, "|") {
		return false // code, or a description of a type
	}
	l := strings.ToLower(v)
	for _, e := range []string{"true", "false", "yes", "no", "file:", "env:", "vault:", "secretref", "/run/secrets", "/var/run/secrets", "kubernetes.io", "http://", "https://"} {
		if strings.HasPrefix(l, e) {
			return false
		}
	}
	classes := 0
	for _, has := range []bool{strings.ContainsAny(v, "abcdefghijklmnopqrstuvwxyz"), strings.ContainsAny(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), strings.ContainsAny(v, "0123456789"), strings.IndexFunc(v, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) >= 0} {
		if has {
			classes++
		}
	}
	return classes >= 2 && entropy(v) >= 3.0
}

// entropy is how unpredictable a value's characters are, in bits each.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	e := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

func settingsFile(p string) bool {
	base := path.Base(p)
	if always[base] || strings.HasPrefix(base, ".env.") {
		return true
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".env", ".properties", ".yml", ".yaml", ".json", ".ini", ".conf", ".cnf", ".cfg", ".config", ".toml", ".tfvars", ".xml":
		return true
	case ".php", ".py", ".js", ".rb":
		// Source code is full of things named token and key. Only the
		// files applications keep their settings in are read this way.
		l := strings.ToLower(base)
		for _, w := range []string{"config", "settings", "secrets", "credentials", "parameters", "local"} {
			if strings.Contains(l, w) {
				return true
			}
		}
	}
	return false
}

func startupFile(p string) bool {
	base := path.Base(p)
	return strings.HasPrefix(p, "etc/cron") || strings.HasPrefix(p, "var/spool/cron") || strings.HasPrefix(p, "etc/profile") || strings.HasPrefix(p, "etc/init.d/") ||
		strings.HasPrefix(p, "etc/systemd/") || base == ".bashrc" || base == ".profile" || base == ".bash_profile" || base == "rc.local" || strings.HasSuffix(base, ".service")
}
