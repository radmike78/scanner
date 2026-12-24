// Package playbook writes Ansible playbooks that carry out the fixes Krino
// recommends.
//
// Krino writes them; it never runs them. A person reads a playbook, decides,
// and runs it as themselves. Each one does the smallest thing that closes
// the vulnerabilities: it adds a single layer to the exact image that was
// scanned, updating only the affected packages to the vendor's fixed builds,
// then proves the result by scanning it again before the fixed image is
// given its name. Nothing is published or deployed unless the person
// running it asks for that.
//
// The playbooks need no root, no "become", no extra Ansible collections and
// no inventory: they run on the machine in front of you with Podman.
package playbook

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"

	"github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/verify"
)

// File is one file to write.
type File struct {
	Name string
	Data []byte
}

// Skipped is a fix there is no playbook for, and why.
type Skipped struct {
	Rank  int
	Title string
	Why   string
}

// Result is everything Render produced.
type Result struct {
	Files []File
	// Playbooks are the playbook file names, in the order to run them.
	Playbooks []string
	Skipped   []Skipped
	// ByRank gives the playbook for a fix, by the fix's place in the plan.
	ByRank map[int]string
}

// Render writes one playbook for every fix that has a package update Krino
// can automate, and a README that explains them and lists the fixes that
// need a person.
func Render(r *explain.Report, now time.Time) Result {
	res := Result{ByRank: map[int]string{}}
	type entry struct {
		fix  explain.Fix
		file string
	}
	var done []entry
	used := map[string]bool{}
	for _, f := range r.Fixes {
		if f.Patch == nil {
			if f.NoFix {
				continue // nothing to install: not a job for a playbook
			}
			res.Skipped = append(res.Skipped, Skipped{f.Rank, f.Title, whyNot(f)})
			continue
		}
		text, err := one(f, r, now)
		if err != nil {
			// The value that was refused is not repeated: it is the last
			// thing that should be copied into another file.
			res.Skipped = append(res.Skipped, Skipped{f.Rank, f.Title, "A package name, image reference or user in this fix is not a plain one, so Krino would not write it into a playbook."})
			continue
		}
		file := fmt.Sprintf("fix-%02d-%s.yml", f.Rank, slug(f.Patch.Image))
		for n := 2; used[file]; n++ {
			file = fmt.Sprintf("fix-%02d-%s-%d.yml", f.Rank, slug(f.Patch.Image), n)
		}
		used[file] = true
		res.Files = append(res.Files, File{file, []byte(text)})
		res.Playbooks = append(res.Playbooks, file)
		res.ByRank[f.Rank] = file
		done = append(done, entry{f, file})
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Fixes for %s\n\n", plainText(r.Scope))
	fmt.Fprintf(&b, "Written by Krino on %s. Krino wrote these files. It has not run them.\n\n", now.UTC().Format("2 January 2006"))
	if len(done) == 0 {
		b.WriteString("There is no fix here that a playbook can carry out. The fixes below need a person.\n\n")
	} else {
		b.WriteString("## What these playbooks do\n\n")
		b.WriteString("Each playbook fixes one image in the smallest way there is:\n\n")
		b.WriteString("1. It takes the exact image that was scanned, pinned by its digest.\n")
		b.WriteString("2. It adds one layer that updates only the affected packages to the vendor's fixed builds.\n   The application, its files and its settings are not touched.\n")
		b.WriteString("3. It scans the result with Krino and stops if any updated package still has a vulnerability with a fix,\n   or if the update brought in a new urgent vulnerability.\n")
		b.WriteString("4. It runs your own check of the application, if you give it one.\n")
		b.WriteString("5. Only then does it give the fixed image its name.\n\n")
		b.WriteString("## What they will not do\n\n")
		b.WriteString("- They do not escalate privileges unless you say so. Everything runs as your normal user, and they stop if started as root.\n")
		b.WriteString("- They do not publish the fixed image unless you set `krino_push_to`.\n")
		b.WriteString("- They do not deploy anything. Rolling the fixed image out is your decision and your process.\n")
		b.WriteString("- They do not change the original image.\n\n")
		b.WriteString("## How to run one\n\n")
		b.WriteString("You need Ansible (`ansible-core` is enough), Podman, and `krino` on your PATH. Run as your normal user.\n\n")
		b.WriteString("Read the playbook first. Then:\n\n```\n")
		fmt.Fprintf(&b, "ansible-playbook %s\n", done[0].file)
		b.WriteString("```\n\n")
		b.WriteString("### If Podman needs escalated privileges\n\n")
		b.WriteString("Everything runs as you by default. If Podman cannot work as your user on this machine, the playbook stops\nbefore changing anything and says so. If an administrator has allowed you to escalate, run it again like this:\n\n```\n")
		fmt.Fprintf(&b, "ansible-playbook %s -e krino_become=true --ask-become-pass\n", done[0].file)
		b.WriteString("```\n\n")
		b.WriteString("Only the Podman steps (build, save, tag, publish) escalate. The scan, and every file the playbook writes,\nstay yours. The fixed image is then in root's Podman storage, not yours.\n\n")
		b.WriteString("Useful settings, each given with `-e`:\n\n")
		b.WriteString("| Setting | What it does |\n|---|---|\n")
		b.WriteString("| `krino_fixed_image=NAME` | The name to give the fixed image. The default is a local name ending in `-fixed` |\n")
		b.WriteString("| `krino_smoke_test='[\"/app/bin/server\",\"--version\"]'` | A command to run inside the fixed image. If it fails, the playbook stops |\n")
		b.WriteString("| `krino_push_to=REGISTRY/REPO:TAG` | Publish the fixed image there once it has passed. Nothing is published without this |\n")
		b.WriteString("| `krino_build_options='[\"--build-arg\",\"HTTPS_PROXY=http://proxy.example:3128\"]'` | Extra options for `podman build`, for example a company proxy |\n")
		b.WriteString("| `krino_bin=/path/to/krino` | Where Krino is, if it is not on your PATH |\n")
		b.WriteString("| `krino_become=true` | Let the Podman steps escalate privileges. Off unless you set it |\n\n")
		b.WriteString("## The playbooks, in the order to run them\n\n")
		for _, e := range done {
			p := e.fix.Patch
			fmt.Fprintf(&b, "### `%s`\n\n", e.file)
			fmt.Fprintf(&b, "- **Image:** `%s`\n", p.Image)
			fmt.Fprintf(&b, "- **Decision:** %s\n", e.fix.Label)
			fmt.Fprintf(&b, "- **Updates:** %d installed package(s) with `%s`\n", len(p.Packages), p.Manager)
			fmt.Fprintf(&b, "- **Expected to close:** %d vulnerabilit(ies)\n", len(p.Closes))
			if !e.fix.Due.IsZero() {
				fmt.Fprintf(&b, "- **Due:** %s\n", e.fix.Due.Format("2 January 2006"))
			}
			b.WriteString("\n")
		}
		b.WriteString("## After it has run\n\n")
		b.WriteString("The fixed image lasts until the application is next built from its old base image, which would bring the\nold packages back. At your next build, rebuild the application on the current base image so the fix stays.\n`krino autofix IMAGE --candidate NEW_IMAGE --containerfile PATH` compares the two and proposes that change.\n\n")
	}
	if len(res.Skipped) > 0 {
		b.WriteString("## Fixes that need a person\n\n")
		for _, s := range res.Skipped {
			fmt.Fprintf(&b, "- **%d. %s** %s\n", s.Rank, plainText(s.Title), s.Why)
		}
		b.WriteString("\nThe report lists the options for each of these, smallest change first.\n")
	}
	res.Files = append(res.Files, File{"README.md", []byte(b.String())})
	return res
}

func whyNot(f explain.Fix) string {
	for _, o := range f.Options {
		if o.Kind == "update_library" || o.Kind == "backport" {
			return "It is a library the application's own build brings in, so the change belongs in the application's source and dependency file. `krino fix-libraries` makes that change, or proposes it as a pull request."
		}
		if o.Kind == "rebuild" && strings.Contains(o.What, "no package manager") {
			return "The image has no package manager, so its packages cannot be updated in place. Rebuild it on the current base image."
		}
	}
	return "It needs the application's own build, which Krino does not have."
}

// plainText keeps a value from breaking out of the Markdown or YAML comment
// it is written into.
func plainText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '`' || r == '|' || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, s)
}

var (
	slugRE = regexp.MustCompile(`[^a-z0-9._-]+`)
	tagRE  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,100}$`)
)

// slug is a short file-safe name for an image.
func slug(ref string) string {
	s := ref
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	s = strings.Trim(slugRE.ReplaceAllString(strings.ToLower(strings.ReplaceAll(s, ":", "-")), "-"), "-.")
	if len(s) > 48 {
		s = s[:48]
	}
	if s == "" {
		s = "image"
	}
	return s
}

// q writes a value as a double-quoted YAML string. Every value has already
// been checked to be a plain reference, package name or identifier; this
// refuses the characters that would let one be read as a template.
func q(s string) (string, error) {
	if strings.Contains(s, "{{") || strings.Contains(s, "{%") || strings.Contains(s, "{#") || strings.ContainsAny(s, "\r\n\x00") {
		return "", fmt.Errorf("a value contains characters that are not allowed in a playbook")
	}
	raw, err := json.Marshal(s)
	return string(raw), err
}

func list(in []string, indent string) (string, error) {
	var b strings.Builder
	for _, s := range in {
		v, err := q(s)
		if err != nil {
			return "", err
		}
		b.WriteString(indent + "- " + v + "\n")
	}
	return b.String(), nil
}

// pipPath is the only form of program name a library fix will run: the
// full path of a pip inside the image.
var pipPath = regexp.MustCompile(`^(/[A-Za-z0-9][A-Za-z0-9._-]*){1,12}/bin/pip3?$`)

// upgrade is the command that updates the named packages and nothing else.
// The vendor's repository decides the version: the newest build in the
// release the image already uses, which is where its security fixes are.
func upgrade(p *explain.Patch) (string, error) {
	manager, pkgs := p.Manager, p.Packages
	if verify.Manager(manager) == verify.ManagerPip {
		// A library is installed at one exact version: the one the scan
		// says closes its vulnerabilities. Nothing else is asked for, so
		// pip changes other libraries only where this one needs it to.
		if !pipPath.MatchString(p.Tool) {
			return "", fmt.Errorf("no pip to install with")
		}
		var specs []string
		for _, name := range pkgs {
			v := p.Versions[name]
			if err := verify.ValidatePackage(verify.ManagerPip, name, v); err != nil || v == "" {
				return "", fmt.Errorf("no exact version to install for %s", name)
			}
			specs = append(specs, name+"=="+v)
		}
		return p.Tool + " install --no-cache-dir --disable-pip-version-check --no-input \\\n      " + strings.Join(specs, " \\\n      "), nil
	}
	// One package to a line, so the file reads easily and a change to the
	// list shows up as one line in a review.
	names := " \\\n      " + strings.Join(pkgs, " \\\n      ") + " \\\n   "
	switch verify.Manager(manager) {
	case verify.ManagerDNF, verify.ManagerYUM, verify.ManagerMicroDNF:
		return fmt.Sprintf("%s -y upgrade%s&& %s clean all", manager, names, manager), nil
	case verify.ManagerAPT:
		return "apt-get update \\\n && apt-get install -y --only-upgrade --no-install-recommends" + names + "&& rm -rf /var/lib/apt/lists/*", nil
	case verify.ManagerAPK:
		return "apk upgrade --no-cache" + strings.TrimSuffix(names, " \\\n   "), nil
	}
	return "", fmt.Errorf("package manager %q is not one Krino writes playbooks for", manager)
}

// one renders the playbook for one fix.
func one(f explain.Fix, r *explain.Report, now time.Time) (string, error) {
	p := f.Patch
	// Checked again here, so this function is safe on its own.
	if err := verify.ValidateImageRef(p.Image); err != nil {
		return "", err
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(p.Digest) {
		return "", fmt.Errorf("the image has no usable digest")
	}
	for _, pkg := range p.Packages {
		if err := verify.ValidatePackage(verify.Manager(p.Manager), pkg, "1"); err != nil {
			return "", err
		}
	}
	if p.User != "" {
		if err := verify.ValidateUser(p.User); err != nil {
			return "", err
		}
	}
	var closes []string
	for _, id := range p.Closes {
		if verify.ValidateFindingID(id) == nil {
			closes = append(closes, id)
		}
	}
	sort.Strings(closes)
	ref, err := name.ParseReference(p.Image)
	if err != nil {
		return "", err
	}
	repo := ref.Context().Name()
	pinned := repo + "@" + p.Digest
	tag := "latest"
	if t, ok := ref.(name.Tag); ok && tagRE.MatchString(t.TagStr()) {
		tag = t.TagStr()
	}
	short := slug(p.Image)
	fixed := "localhost/krino-fixed/" + short + ":" + tag + "-fixed"
	if len(tag)+6 > 120 {
		fixed = "localhost/krino-fixed/" + short + ":fixed"
	}
	candidate := "localhost/krino-candidate/" + short + ":" + p.Digest[7:19]

	run, err := upgrade(p)
	if err != nil {
		return "", err
	}
	// Urgent vulnerabilities the image had before. A new one after the
	// update means the update made something worse.
	var before []string
	for _, v := range r.Vulns {
		if (v.Bucket == explain.FixNow || v.Bucket == explain.FixSoon) && verify.ValidateFindingID(v.ID) == nil {
			before = append(before, v.ID)
		}
	}
	sort.Strings(before)

	var cf strings.Builder
	cf.WriteString("# Written by Krino. Updates only the packages that have a published fix.\n")
	cf.WriteString("FROM " + pinned + "\n")
	if p.User != "" {
		cf.WriteString("# The update needs root inside the build. The image's own user is restored below.\n")
		cf.WriteString("USER root\n")
	}
	cf.WriteString("RUN " + run + "\n")
	if p.User != "" {
		cf.WriteString("USER " + p.User + "\n")
	}
	cf.WriteString("LABEL dev.krino.fixed-from=\"" + p.Digest + "\"\n")
	if strings.Contains(cf.String(), "{{") || strings.Contains(cf.String(), "{%") {
		return "", fmt.Errorf("a value contains characters that are not allowed in a playbook")
	}
	var cfBlock strings.Builder
	for _, line := range strings.Split(strings.TrimRight(cf.String(), "\n"), "\n") {
		cfBlock.WriteString("          " + line + "\n")
	}

	vals := map[string]string{}
	for k, v := range map[string]string{"source": pinned, "fixed": fixed, "candidate": candidate, "short": short, "shown": p.Image} {
		if vals[k], err = q(v); err != nil {
			return "", err
		}
	}
	pkgList, err := list(p.Packages, "      ")
	if err != nil {
		return "", err
	}
	closeList, err := list(closes, "      ")
	if err != nil {
		return "", err
	}
	beforeList, err := list(before, "      ")
	if err != nil {
		return "", err
	}
	if beforeList == "" {
		beforeList = ""
	}
	empty := func(s string) string {
		if s == "" {
			return " []\n"
		}
		return "\n" + s
	}

	due := ""
	if !f.Due.IsZero() {
		due = ", due " + f.Due.Format("2 January 2006")
	}
	// What counts as proof. An operating system update is proved when no
	// updated package has a fix left to take. A library moved to one exact
	// version is proved when every vulnerability that version was meant to
	// close is closed: others in the same library may need a new major
	// version, and are not this fix's to close.
	proof := `        - name: Stop if an updated package still has a vulnerability with a fix
          ansible.builtin.assert:
            that: krino_unfixed | length == 0
            fail_msg: >-
              The update did not fix everything it should have. These packages
              still have a vulnerability with a published fix:
              {{ krino_unfixed | join(', ') }}. The package repositories the
              build used may be out of date. The fixed image was not named.
            quiet: true`
	if len(p.Versions) > 0 {
		proof = `        - name: Stop if a vulnerability this fix was for is still there
          ansible.builtin.assert:
            that: (krino_closes | difference(krino_closed)) | length == 0
            fail_msg: >-
              The update did not close everything it should have. Still there:
              {{ krino_closes | difference(krino_closed) | join(', ') }}. The
              library may be installed somewhere this image's pip does not
              manage, such as a virtual environment. The fixed image was not
              named.
            quiet: true`
	}
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "# Written by Krino on %s. Krino wrote this file. It has not run it.\n", now.UTC().Format("2 January 2006"))
	b.WriteString("#\n")
	fmt.Fprintf(&b, "# Image:     %s\n", plainText(p.Image))
	fmt.Fprintf(&b, "# Decision:  %s%s\n", plainText(f.Label), due)
	if len(p.Versions) > 0 {
		fmt.Fprintf(&b, "# Fix:       install the fixed version of %d Python librar(ies), in place.\n", len(p.Packages))
	} else {
		fmt.Fprintf(&b, "# Fix:       update %d installed package(s) to the vendor's fixed builds, in place.\n", len(p.Packages))
	}
	fmt.Fprintf(&b, "#            Expected to close %d vulnerabilit(ies).\n", len(closes))
	b.WriteString("#\n")
	b.WriteString("# What it does: adds one layer to the exact image that was scanned, scans the result,\n")
	b.WriteString("# and only if that passes gives the fixed image its name.\n")
	b.WriteString("# What it does not do: publish anything (unless krino_push_to is set), deploy anything,\n")
	b.WriteString("# or change the original image.\n")
	b.WriteString("#\n")
	b.WriteString("# Run it as your normal user:  ansible-playbook THIS_FILE\n")
	b.WriteString("# Everything runs as you. If Podman needs escalated privileges on this machine and you\n")
	b.WriteString("# are allowed to escalate, add:  -e krino_become=true --ask-become-pass\n")
	b.WriteString("# Only the Podman steps escalate. The scan and the files stay yours.\n")
	b.WriteString("# Needs: ansible-core, podman, and krino on your PATH.\n")
	b.WriteString("\n")
	fmt.Fprintf(&b, "- name: Fix %s by updating only the affected packages\n", yamlName(short))
	b.WriteString(`  hosts: localhost
  connection: local
  gather_facts: false
  become: false

  vars:
    # The exact image that was scanned, pinned by digest.
    krino_source_image: ` + vals["source"] + `
    # The name the fixed image is given once it has passed every check.
    krino_fixed_image: ` + vals["fixed"] + `
    # A temporary name used while the fix is being checked.
    krino_candidate_image: ` + vals["candidate"] + `
    krino_work_dir: "{{ playbook_dir }}/krino-work/` + short + `"
    krino_bin: krino
    # An optional command to run inside the fixed image, as a list. If it
    # fails, the playbook stops. Example: ["/app/bin/server", "--version"]
    krino_smoke_test: []
    # Where to publish the fixed image. Empty means do not publish.
    krino_push_to: ""
    # Extra options for podman build, as a list. For example a company
    # proxy: ["--build-arg", "HTTPS_PROXY=http://proxy.example:3128"]
    krino_build_options: []
    # Escalated privileges. Off by default: everything runs as you.
    # Set to true only if Podman cannot work as your user on this machine
    # and an administrator has allowed you to escalate. Only the Podman
    # steps use it. Add --ask-become-pass (-K) if a password is needed.
    krino_become: false
    # Set to true only if an administrator has decided the whole playbook
    # may be started as root, for example inside a build container.
    krino_allow_root: false
    # The installed packages this updates.
    krino_packages:` + empty(pkgList) + `    # The vulnerabilities this is expected to close.
    krino_closes:` + empty(closeList) + `    # The urgent vulnerabilities the image had before the fix.
    krino_urgent_before:` + empty(beforeList) + `
  tasks:
    - name: Find out who is running this
      ansible.builtin.command:
        argv: [id, -u]
      register: krino_uid
      changed_when: false

    - name: Stop if this was started as root
      ansible.builtin.assert:
        that: krino_uid.stdout != "0" or (krino_allow_root | bool)
        fail_msg: >-
          Start this playbook as your normal user, not as root. If Podman
          needs escalated privileges here, keep running as yourself and add
          -e krino_become=true so that only the Podman steps escalate. An
          administrator can allow the whole playbook to run as root with
          -e krino_allow_root=true.
        quiet: true

    - name: Check that Podman works
      ansible.builtin.command:
        argv: [podman, info]
      become: "{{ krino_become | bool }}"
      register: krino_podman
      changed_when: false
      failed_when: false

    - name: Stop if Podman does not work, and say what to do
      ansible.builtin.assert:
        that: krino_podman.rc == 0
        fail_msg: >-
          {{ 'Podman did not work even with escalated privileges. Check that
          Podman is installed and that you are allowed to escalate (add
          --ask-become-pass if a password is needed).'
          if (krino_become | bool) else
          'Podman did not work as your user. Nothing was changed. Either ask
          an administrator to set up rootless Podman for you (it needs
          entries for your user in /etc/subuid and /etc/subgid), or, if you
          are allowed to escalate, run this again with -e krino_become=true
          and --ask-become-pass. Only the Podman steps will escalate.' }}
        quiet: true

    - name: Make a private working directory
      ansible.builtin.file:
        path: "{{ krino_work_dir }}"
        state: directory
        mode: "0700"

    - name: Write the build file for the fix
      ansible.builtin.copy:
        dest: "{{ krino_work_dir }}/Containerfile"
        mode: "0600"
        content: |
` + cfBlock.String() + `
    - name: Build, check and name the fixed image
      block:
        - name: Build the candidate image
          ansible.builtin.command:
            argv: >-
              {{ ['podman', 'build', '--pull=missing'] + krino_build_options
                 + ['--tag', krino_candidate_image,
                    '--file', krino_work_dir + '/Containerfile', krino_work_dir] }}
          become: "{{ krino_become | bool }}"
          register: krino_build
          changed_when: krino_build.rc == 0
          failed_when: false

        - name: Stop if the build failed, and say why
          ansible.builtin.assert:
            that: krino_build.rc == 0
            fail_msg: >-
              The build failed. Nothing was named or published. The last lines
              it printed were:
              {{ (krino_build.stderr_lines | reject('search', 'level=warning') | select | list)[-5:]
                 | map('truncate', 300, true) | join(' // ') }}
              {{ '' if (krino_become | bool) else
              'If this is about user IDs, namespaces or permissions, rootless
              Podman is not fully set up for your user: ask an administrator
              to add your user to /etc/subuid and /etc/subgid, or, if you are
              allowed to escalate, run this again with -e krino_become=true
              and --ask-become-pass.' }}
              If it could not reach the package repositories, give the build
              your proxy with krino_build_options.
            quiet: true

        - name: Remove any earlier copy of the candidate file
          ansible.builtin.file:
            path: "{{ krino_work_dir }}/candidate.tar"
            state: absent

        - name: Save the candidate to a file so it can be checked before it is used
          ansible.builtin.command:
            argv:
              - podman
              - save
              - --output
              - "{{ krino_work_dir }}/candidate.tar"
              - "{{ krino_candidate_image }}"
          become: "{{ krino_become | bool }}"
          changed_when: true

        # With escalated privileges the file belongs to root. The scan runs
        # as you, so the file is handed back to you and to nobody else.
        - name: Hand the candidate file back to you
          ansible.builtin.file:
            path: "{{ krino_work_dir }}/candidate.tar"
            owner: "{{ krino_uid.stdout }}"
            mode: "0600"
          become: "{{ krino_become | bool }}"
          when: krino_become | bool

        - name: Scan the candidate with Krino
          ansible.builtin.command:
            argv:
              - "{{ krino_bin }}"
              - assess
              - "docker-archive:{{ krino_work_dir }}/candidate.tar"
              - --format=json
              - --report=
              - --provenance=false
          register: krino_scan
          changed_when: false

        - name: Read what the candidate still has
          ansible.builtin.set_fact:
            krino_after: "{{ (krino_scan.stdout | from_json).vulnerabilities }}"

        - name: Work out what the fix did
          ansible.builtin.set_fact:
            # Updated packages that still have a vulnerability with a fix.
            krino_unfixed: >-
              {{ krino_after | map(attribute='affected') | flatten
                 | selectattr('fixed', 'defined') | selectattr('fixed')
                 | selectattr('package', 'in', krino_packages)
                 | map(attribute='package') | unique | sort }}
            krino_closed: >-
              {{ krino_closes | difference(krino_after | rejectattr('decision', 'equalto', 'no_action')
                                           | map(attribute='id') | list) }}
            krino_new_urgent: >-
              {{ krino_after | selectattr('decision', 'in', ['fix_now', 'fix_soon'])
                 | map(attribute='id') | difference(krino_urgent_before) | sort }}

` + proof + `

        - name: Stop if the update brought in a new urgent vulnerability
          ansible.builtin.assert:
            that: krino_new_urgent | length == 0
            fail_msg: >-
              The update brought in urgent vulnerabilities the image did not
              have before: {{ krino_new_urgent | join(', ') }}.
              The fixed image was not named.
            quiet: true

        - name: Run your own check of the application
          ansible.builtin.command:
            argv: "{{ ['podman', 'run', '--rm', '--network=none', krino_candidate_image] + krino_smoke_test }}"
          become: "{{ krino_become | bool }}"
          when: krino_smoke_test | length > 0
          changed_when: false

        - name: Give the fixed image its name
          ansible.builtin.command:
            argv: [podman, tag, "{{ krino_candidate_image }}", "{{ krino_fixed_image }}"]
          become: "{{ krino_become | bool }}"
          changed_when: true

        - name: Publish the fixed image
          ansible.builtin.command:
            argv: [podman, push, "{{ krino_fixed_image }}", "{{ krino_push_to }}"]
          become: "{{ krino_become | bool }}"
          when: krino_push_to | length > 0
          changed_when: true

        - name: Say what happened
          ansible.builtin.debug:
            msg:
              - "Fixed image: {{ krino_fixed_image }}"
              - >-
                {{ 'It is in the Podman storage of the root user, because krino_become was used.'
                   if (krino_become | bool) else 'It is in your own Podman storage.' }}
              - "Closed {{ krino_closed | length }} of the {{ krino_closes | length }} vulnerabilities this fix was for."
              - >-
                {{ 'Any that remain are also in a package that has no fix yet.'
                   if (krino_closed | length) < (krino_closes | length) else 'None of them remain.' }}
              - >-
                {{ ('Published to ' + krino_push_to + '.') if (krino_push_to | length > 0)
                   else 'Not published. Set krino_push_to to publish it.' }}
              - "Not deployed. Rolling it out is your decision."
              - "At the next build, rebuild the application on the current base image so the fix stays."

      always:
        - name: Remove the candidate file
          ansible.builtin.file:
            path: "{{ krino_work_dir }}/candidate.tar"
            state: absent

        # Removing an image by one of its names removes only that name while
        # it has another. So this leaves the fixed image alone when the fix
        # passed, and removes the candidate altogether when it did not.
        - name: Remove the temporary candidate name
          ansible.builtin.command:
            argv: [podman, rmi, "{{ krino_candidate_image }}"]
          become: "{{ krino_become | bool }}"
          changed_when: false
          failed_when: false
`)
	return b.String(), nil
}

// yamlName makes a value safe inside an unquoted play name.
func yamlName(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, s)
}
