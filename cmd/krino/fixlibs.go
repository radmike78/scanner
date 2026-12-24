package main

import (
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/depfix"
	"github.com/radmike78/scanner/pkg/github"
)

// repeated collects a flag given more than once.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

// fixLibrariesCmd takes what a scan found in an application's libraries to
// where the application is built from: the version numbers in its
// dependency files, changed in a directory or proposed as a pull request.
func fixLibrariesCmd(args []string) error { return fixLibraries(args, os.Stdout) }

func fixLibraries(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("fix-libraries", flag.ContinueOnError)
	bundlePath := fl.String("bundle", "", "the scan to work from, as krino scan or krino assess wrote it with --output")
	dir := fl.String("dir", "", "the application's source directory. Without --write, nothing in it is changed")
	write := fl.Bool("write", false, "with --dir, change the files")
	allowMajor := fl.Bool("allow-major", false, "also move a library to a new major version when that is what closing everything takes. Off by default: a new major version is a decision for a person")
	repoName := fl.String("repository", "", "propose the change as a pull request to this connected repository (krino integrate add github NAME): its files, its branch and its token")
	path := fl.String("integrations", "", "with --repository, the integrations file")
	ghRepo := fl.String("github", "", "propose the change as a pull request against this repository, as owner/name")
	var files repeated
	fl.Var(&files, "file", "with --github, a dependency file in the repository to change (repeatable): requirements.txt, pyproject.toml, package.json, pom.xml, build.gradle, go.mod")
	ghBase := fl.String("base-branch", "", "branch to open the pull request against (default: the repository's default branch)")
	ghTokenFile := fl.String("github-token-file", "", "file holding the GitHub token (default: $GITHUB_TOKEN or $GH_TOKEN)")
	ghAPI := fl.String("github-api", "", "GitHub API base URL, for GitHub Enterprise")
	ghDraft := fl.Bool("draft", false, "open the pull request as a draft")
	dryRun := fl.Bool("dry-run", false, "with --github or --repository, print what would be proposed and stop")
	if err := fl.Parse(args); err != nil {
		return err
	}
	usage := "usage: krino fix-libraries --bundle FILE (--dir DIR [--write] | --repository NAME [--dry-run] | --github OWNER/NAME --file PATH [--file PATH]... [--dry-run])"
	ways := 0
	for _, w := range []string{*dir, *ghRepo, *repoName} {
		if w != "" {
			ways++
		}
	}
	if *bundlePath == "" || fl.NArg() != 0 || ways != 1 || *ghRepo != "" && len(files) == 0 || *write && *dir == "" ||
		*repoName != "" && (len(files) > 0 || *ghTokenFile != "" || *ghAPI != "" || *ghBase != "") {
		return fmt.Errorf("%s", usage)
	}
	b, err := bundle.Load(*bundlePath)
	if err != nil {
		return err
	}
	l := libFix{b: b, dir: *dir, write: *write, allowMajor: *allowMajor, files: files, base: *ghBase, draft: *ghDraft, dryRun: *dryRun}
	switch {
	case *repoName != "":
		// A connected repository brings its own files, branch and token.
		src, in, err := sourceFor(integrationStore(*path), *repoName)
		if err != nil {
			return err
		}
		if l.client, err = src.client(in); err != nil {
			return err
		}
		l.repo, l.files, l.base, l.draft = src.repo, src.files, src.base, src.draft || *ghDraft
	case *ghRepo != "":
		if l.repo, err = github.ParseRepo(*ghRepo); err != nil {
			return err
		}
		token := ""
		if *ghTokenFile != "" {
			raw, err := os.ReadFile(*ghTokenFile)
			if err != nil {
				return err
			}
			token = strings.TrimSpace(string(raw))
		}
		if l.client, err = github.New(token, *ghAPI); err != nil {
			return err
		}
	}
	_, err = l.run(context.Background(), out)
	return err
}

// libFix is one run of the library fixes: what the scan found, and where
// the application is built from, either a directory or a repository.
type libFix struct {
	b          *bundle.Bundle
	allowMajor bool
	// A directory on this machine, changed only when write is set.
	dir   string
	write bool
	// Or a repository, to which the change is proposed as a pull request
	// unless dryRun is set.
	client *github.Client
	repo   github.Repo
	files  []string
	base   string
	draft  bool
	dryRun bool
}

// libResult is what a run came to.
type libResult struct {
	// Wanted counts the libraries with a published fix, and Changed the
	// files a change was worked out for.
	Wanted, Changed int
	// Title is what the change is called, URL the pull request when one
	// was opened or found, and Note what GitHub said about it.
	Title, URL, Note string
}

// run works out the change and carries it as far as it was asked to,
// writing what it did, file by file, in words a reviewer can check.
func (l libFix) run(ctx context.Context, out io.Writer) (libResult, error) {
	var res libResult
	wants := depfix.Choose(l.b.Findings, l.allowMajor)
	res.Wanted = len(wants)
	if len(wants) == 0 {
		fmt.Fprintln(out, "The scan found no Python, Node, Java or Go library with a published fix. There is nothing to change.")
		return res, nil
	}

	type edited struct {
		path, after string
		applied     []depfix.Applied
		notes       []string
	}
	var edits []edited
	client, repo := l.client, l.repo
	var baseName, baseSHA string
	var err error

	if l.dir != "" {
		root, err := filepath.Abs(l.dir)
		if err != nil {
			return res, err
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// Other people's code, and what a build leaves behind.
				switch d.Name() {
				case ".git", "node_modules", "vendor", ".venv", "venv", "target", "dist", "build", "__pycache__":
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			if !d.Type().IsRegular() || !depfix.Candidate(rel) {
				return nil
			}
			data, err := fileguard.Read(p, 4<<20, false)
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			after, applied, notes := depfix.Apply(rel, string(data), wants)
			if len(applied)+len(notes) > 0 {
				edits = append(edits, edited{filepath.ToSlash(rel), after, applied, notes})
			}
			return nil
		})
		if err != nil {
			return res, err
		}
	} else {
		for _, p := range l.files {
			if !depfix.Candidate(p) {
				return res, fmt.Errorf("%s is not a file Krino changes. It changes %s", p, depfix.Files)
			}
		}
		if baseName, baseSHA, err = client.Base(ctx, repo, l.base); err != nil {
			return res, err
		}
		for _, p := range l.files {
			// Read at the commit the pull request will be made on, so
			// the change is worked out against what is really there.
			f, err := client.GetFile(ctx, repo, p, baseSHA)
			if err != nil {
				return res, err
			}
			after, applied, notes := depfix.Apply(p, f.Contents, wants)
			if len(applied)+len(notes) > 0 {
				edits = append(edits, edited{p, after, applied, notes})
			}
		}
	}

	// What was done, file by file, in words a reviewer can check.
	var body strings.Builder
	changed, closes, libs := 0, map[string]bool{}, map[string]bool{}
	handled := map[string]bool{}
	for _, e := range edits {
		if len(e.applied) > 0 {
			changed++
			fmt.Fprintf(&body, "**%s**\n\n", e.path)
		}
		for _, a := range e.applied {
			libs[a.Name], handled[a.Type+a.Name] = true, true
			for _, id := range a.Closes {
				closes[id] = true
			}
			fmt.Fprintf(&body, "- line %d: %s %s → %s. Closes %s.", a.Line, a.Name, a.Was, a.To, list(a.Closes, 8))
			if len(a.Remain) > 0 {
				fmt.Fprintf(&body, " %s left open, because %s fixed only in a new major version: %s.", count(len(a.Remain), "vulnerability is", "vulnerabilities are"),
					map[bool]string{true: "it is", false: "they are"}[len(a.Remain) == 1], list(a.Remain, 8))
			}
			body.WriteString("\n")
		}
		if len(e.applied) > 0 {
			body.WriteString("\n")
		}
	}
	var left []string
	for _, e := range edits {
		for _, n := range e.notes {
			left = append(left, e.path+", "+n)
		}
	}
	for _, w := range wants {
		switch {
		case handled[w.Type+w.Name]:
		case w.Name == "pip" || w.Name == "setuptools" || w.Name == "wheel":
			// These arrive with Python itself, not from the
			// application's files.
			left = append(left, fmt.Sprintf("%s %s comes with Python in the image, not from these files. A newer base image, or the fix options in the report, cover it", w.Name, w.From))
		case w.To == "":
			left = append(left, fmt.Sprintf("%s %s: every fix is in a new major version, so it was not moved (%s). Run again with --allow-major to take it", w.Name, w.From, list(w.Remain, 6)))
		default:
			found := false
			for _, e := range edits {
				for _, n := range e.notes {
					found = found || strings.Contains(n, w.Name)
				}
			}
			if !found {
				left = append(left, fmt.Sprintf("%s %s → %s: no file names it at an exact version. Another library probably brings it in, so it moves when that one does or when a lock file is refreshed", w.Name, w.From, w.To))
			}
		}
	}
	sort.Strings(left)
	if len(left) > 0 {
		body.WriteString("**Left for a person**\n\n")
		for _, l := range left {
			body.WriteString("- " + l + "\n")
		}
		body.WriteString("\n")
	}
	body.WriteString("**Before merging**\n\n- Only version numbers were changed.\n")
	kinds := map[string]bool{}
	for _, e := range edits {
		if len(e.applied) > 0 {
			kinds[filepath.Base(e.path)] = true
		}
	}
	if kinds["package.json"] {
		body.WriteString("- package-lock.json was not changed. Run `npm install` so it matches, and commit the result.\n")
	}
	if kinds["pyproject.toml"] {
		body.WriteString("- A lock file such as poetry.lock or uv.lock was not changed. Refresh it with the tool that writes it, and commit the result.\n")
	}
	if kinds["go.mod"] {
		body.WriteString("- go.sum was not changed. Run `go mod tidy` so it matches, and commit the result.\n")
	}
	if kinds["build.gradle"] || kinds["build.gradle.kts"] {
		body.WriteString("- If the build locks its dependencies, refresh the lock files with `gradle dependencies --write-locks`, and commit the result.\n")
	}
	for k := range kinds {
		if strings.HasSuffix(k, ".txt") {
			body.WriteString("- If a tool such as pip-compile writes the requirements file, make the same change where that tool reads it.\n")
			break
		}
	}
	body.WriteString("- Run the application's tests, then scan the rebuilt image. That scan is the proof the vulnerabilities are gone.\n")

	fmt.Fprint(out, strings.ReplaceAll(body.String(), "**", ""))
	res.Changed = changed
	if changed == 0 {
		fmt.Fprintln(out, "\nNo file was changed.")
		return res, nil
	}
	title := fmt.Sprintf("Update %s to close %s", count(len(libs), "library", "libraries"), count(len(closes), "vulnerability", "vulnerabilities"))

	res.Title = title

	if l.dir != "" {
		if !l.write {
			fmt.Fprintf(out, "\nNothing was written. Run again with --write to change %s.\n", count(changed, "file", "files"))
			return res, nil
		}
		root, _ := filepath.Abs(l.dir)
		for _, e := range edits {
			if len(e.applied) == 0 {
				continue
			}
			target := filepath.Join(root, filepath.FromSlash(e.path))
			if err := fileguard.Replace(target, func(w io.Writer) error { _, err := io.WriteString(w, e.after); return err }); err != nil {
				return res, fmt.Errorf("%s: %w", e.path, err)
			}
		}
		fmt.Fprintf(out, "\n%s changed. %s\n", count(changed, "file was", "files were"), title+".")
		return res, nil
	}

	// The branch is named for the change, so the same change proposed
	// twice finds the pull request that is already open.
	h := sha256.New()
	var changes []github.Change
	for _, e := range edits {
		if len(e.applied) > 0 {
			fmt.Fprintf(h, "%s\x00%s\x00", e.path, e.after)
			changes = append(changes, github.Change{Path: e.path, Contents: e.after})
		}
	}
	branch := fmt.Sprintf("krino/fix-libraries-%x", h.Sum(nil)[:6])
	if l.dryRun {
		fmt.Fprintf(out, "\nNothing was sent. This would open a pull request against %s (%s) from the branch %s, changing %s:\n  %s\n", repo, baseName, branch, count(changed, "file", "files"), title)
		return res, nil
	}
	opened, err := client.OpenMany(ctx, github.ManyRequest{Repo: repo, Branch: branch, BaseSHA: baseSHA, BaseBranch: baseName, Files: changes,
		CommitMessage: title + "\n\nProposed by Krino from a scan. Only version numbers were changed.",
		Title:         title, Body: "Proposed by Krino from a scan of the built image.\n\n" + body.String(), Labels: []string{"krino/fix"}, Draft: l.draft})
	if err != nil {
		return res, err
	}
	res.URL, res.Note = opened.URL, opened.Note
	if opened.Note != "" {
		fmt.Fprintf(out, "\n%s: %s\n", opened.URL, opened.Note)
		return res, nil
	}
	fmt.Fprintf(out, "\nOpened %s\nKrino does not merge it. Review it, let your tests run, and merge it yourself.\n", opened.URL)
	return res, nil
}

// list writes a few identifiers, and says how many more there are.
func list(ids []string, most int) string {
	if len(ids) <= most {
		return strings.Join(ids, ", ")
	}
	return strings.Join(ids[:most], ", ") + fmt.Sprintf(" and %d more", len(ids)-most)
}
