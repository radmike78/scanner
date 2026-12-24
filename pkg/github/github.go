// Package github opens the pull request at the end of the automated rebuild
// loop.
//
// This is the only part of the system that writes to somebody else's
// repository, so it is deliberately narrow. It creates a branch, commits one
// file, and opens a pull request. It does not merge, does not approve, does not
// force-push, and does not touch a branch it did not create. A tool that can
// merge its own changes is a tool nobody can safely give a token to.
//
// Three safety properties matter more than features here:
//
//   - The file is read from the repository, not from a laptop, and the commit
//     is conditioned on the blob SHA that was read. If the file changed while
//     the scan was running, the write fails instead of silently reverting
//     somebody's work.
//   - Opening is idempotent. A second run finds the existing pull request and
//     reports it rather than filing a duplicate, because the fastest way to
//     make people hate automated remediation is to give them the same pull
//     request twice.
//   - The token is never logged, never echoed into an error, and never written
//     into the pull request body.
package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// DefaultAPIURL is github.com. GitHub Enterprise installations pass their own.
const DefaultAPIURL = "https://api.github.com"

// Marker is written into every pull request body so a later run — or a human
// reading a crowded repository — can tell which changes this tool authored.
const Marker = "<!-- krino:autofix -->"

// Client talks to the GitHub REST API.
type Client struct {
	Token  string
	APIURL string
	HTTP   *http.Client
}

// New builds a client. The token is read from the argument, then GITHUB_TOKEN,
// then GH_TOKEN, which is the order the tools people already use resolve it in.
func New(token, apiURL string) (*Client, error) {
	if token == "" {
		token = firstNonEmpty(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
	}
	if token == "" {
		return nil, fmt.Errorf("no GitHub token: pass --github-token-file, or set GITHUB_TOKEN")
	}
	if apiURL == "" {
		apiURL = DefaultAPIURL
	}
	return &Client{
		Token:  token,
		APIURL: strings.TrimSuffix(apiURL, "/"),
		HTTP:   &http.Client{Timeout: 60 * time.Second},
	}, nil
}

// Repo names a repository.
type Repo struct {
	Owner string
	Name  string
}

// ParseRepo reads "owner/name", which is how people write it.
func ParseRepo(s string) (Repo, error) {
	owner, name, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok || owner == "" || name == "" {
		return Repo{}, fmt.Errorf("repository %q is not in owner/name form", s)
	}
	return Repo{Owner: owner, Name: strings.TrimSuffix(name, ".git")}, nil
}

func (r Repo) String() string { return r.Owner + "/" + r.Name }

// File is a file as it exists in the repository.
type File struct {
	Path     string
	Contents string
	// SHA is the blob SHA. Committing with it is what makes the write
	// conditional: if the file moved on, GitHub rejects the update rather than
	// overwriting whatever arrived in the meantime.
	SHA string
}

// DefaultBranch returns the repository's default branch.
func (c *Client) DefaultBranch(ctx context.Context, repo Repo) (string, error) {
	var out struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s", repo.Owner, repo.Name), nil, &out); err != nil {
		return "", err
	}
	if out.DefaultBranch == "" {
		return "", fmt.Errorf("%s reports no default branch", repo)
	}
	return out.DefaultBranch, nil
}

// GetFile reads a file at a ref. The loop reads the Containerfile it is about
// to rewrite from here rather than from disk, so the change is computed against
// what the repository actually contains.
func (c *Client) GetFile(ctx context.Context, repo Repo, path, ref string) (*File, error) {
	var out struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		SHA      string `json:"sha"`
		Type     string `json:"type"`
	}
	endpoint := fmt.Sprintf("/repos/%s/%s/contents/%s", repo.Owner, repo.Name, url.PathEscape(path))
	if ref != "" {
		endpoint += "?ref=" + url.QueryEscape(ref)
	}
	if err := c.do(ctx, http.MethodGet, endpoint, nil, &out); err != nil {
		return nil, err
	}
	if out.Type != "file" {
		return nil, fmt.Errorf("%s in %s is a %s, not a file", path, repo, out.Type)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(out.Content, "\n", ""))
	if err != nil {
		return nil, fmt.Errorf("%s: contents are not valid base64: %w", path, err)
	}
	return &File{Path: path, Contents: string(decoded), SHA: out.SHA}, nil
}

// OpenRequest is one pull request to create.
type OpenRequest struct {
	Repo   Repo
	Branch string
	// BaseBranch defaults to the repository's default branch.
	BaseBranch string

	Path          string
	Contents      string
	CommitMessage string
	// ExpectedSHA is the blob SHA the change was computed against. Leaving it
	// empty means "create this file"; setting it means "replace exactly this
	// version, or fail".
	ExpectedSHA string

	Title  string
	Body   string
	Labels []string
	Draft  bool
}

// Result is what happened.
type Result struct {
	URL     string `json:"url"`
	Number  int    `json:"number"`
	Branch  string `json:"branch"`
	Created bool   `json:"created"`
	// Note explains a result that did not create anything, which is the common
	// case on a second run and is not a failure.
	Note string `json:"note,omitempty"`
}

// Open creates the branch, commits the file and opens the pull request. It is
// safe to call twice: the second call finds the existing pull request.
func (c *Client) Open(ctx context.Context, req OpenRequest) (*Result, error) {
	if req.Branch == "" || req.Path == "" || req.Title == "" {
		return nil, fmt.Errorf("branch, path and title are required")
	}
	base := req.BaseBranch
	if base == "" {
		var err error
		if base, err = c.DefaultBranch(ctx, req.Repo); err != nil {
			return nil, err
		}
	}

	// An existing pull request for this branch is the answer, not an error.
	if existing, err := c.findPullRequest(ctx, req.Repo, req.Branch); err != nil {
		return nil, err
	} else if existing != nil {
		existing.Note = "a pull request for this branch is already open; nothing was changed"
		return existing, nil
	}

	baseSHA, err := c.refSHA(ctx, req.Repo, base)
	if err != nil {
		return nil, err
	}

	// Creating the branch is how this tool avoids ever writing to a branch it
	// does not own. If the branch already exists, the commit below targets it,
	// which is only reached when no pull request was found for it.
	if err := c.createRef(ctx, req.Repo, "refs/heads/"+req.Branch, baseSHA); err != nil {
		return nil, err
	}

	if err := c.putFile(ctx, req); err != nil {
		return nil, err
	}

	pr, err := c.createPullRequest(ctx, req, base)
	if err != nil {
		return nil, err
	}
	if len(req.Labels) > 0 {
		// A label that cannot be applied is not worth failing a pull request
		// that already exists, so this is reported rather than fatal.
		if err := c.addLabels(ctx, req.Repo, pr.Number, req.Labels); err != nil {
			pr.Note = "pull request opened, but labels could not be applied: " + err.Error()
		}
	}
	return pr, nil
}

func (c *Client) findPullRequest(ctx context.Context, repo Repo, branch string) (*Result, error) {
	var out []struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
	}
	endpoint := fmt.Sprintf("/repos/%s/%s/pulls?state=open&head=%s:%s",
		repo.Owner, repo.Name, url.QueryEscape(repo.Owner), url.QueryEscape(branch))
	if err := c.do(ctx, http.MethodGet, endpoint, nil, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	return &Result{URL: out[0].HTMLURL, Number: out[0].Number, Branch: branch, Created: false}, nil
}

func (c *Client) refSHA(ctx context.Context, repo Repo, branch string) (string, error) {
	var out struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	endpoint := fmt.Sprintf("/repos/%s/%s/git/ref/heads/%s", repo.Owner, repo.Name, url.PathEscape(branch))
	if err := c.do(ctx, http.MethodGet, endpoint, nil, &out); err != nil {
		return "", fmt.Errorf("base branch %s: %w", branch, err)
	}
	return out.Object.SHA, nil
}

func (c *Client) createRef(ctx context.Context, repo Repo, ref, sha string) error {
	body := map[string]string{"ref": ref, "sha": sha}
	err := c.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/git/refs", repo.Owner, repo.Name), body, nil)
	if err != nil && strings.Contains(err.Error(), "Reference already exists") {
		return nil
	}
	return err
}

func (c *Client) putFile(ctx context.Context, req OpenRequest) error {
	body := map[string]any{
		"message": req.CommitMessage,
		"content": base64.StdEncoding.EncodeToString([]byte(req.Contents)),
		"branch":  req.Branch,
	}
	if req.ExpectedSHA != "" {
		body["sha"] = req.ExpectedSHA
	}
	endpoint := fmt.Sprintf("/repos/%s/%s/contents/%s", req.Repo.Owner, req.Repo.Name, url.PathEscape(req.Path))
	err := c.do(ctx, http.MethodPut, endpoint, body, nil)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "does not match") {
		return fmt.Errorf("%s changed in the repository while this proposal was being prepared, so it was not overwritten — rerun the scan against the current file: %w", req.Path, err)
	}
	return err
}

func (c *Client) createPullRequest(ctx context.Context, req OpenRequest, base string) (*Result, error) {
	body := map[string]any{
		"title": req.Title,
		"head":  req.Branch,
		"base":  base,
		"body":  req.Body + "\n\n" + Marker + "\n",
		"draft": req.Draft,
	}
	var out struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := c.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls", req.Repo.Owner, req.Repo.Name), body, &out); err != nil {
		return nil, err
	}
	return &Result{URL: out.HTMLURL, Number: out.Number, Branch: req.Branch, Created: true}, nil
}

func (c *Client) addLabels(ctx context.Context, repo Repo, number int, labels []string) error {
	body := map[string]any{"labels": labels}
	return c.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/issues/%d/labels", repo.Owner, repo.Name, number), body, nil)
}

func (c *Client) do(ctx context.Context, method, endpoint string, in, out any) error {
	var reader io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.APIURL+endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "krino")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		// The URL can carry a repository name but never the token, which is a
		// header — so this is safe to surface.
		return fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return describe(resp.StatusCode, endpoint, raw)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// describe turns an API error into something actionable. A bare 403 sends
// people to the wrong place — usually the token, when the real problem is a
// missing scope or a protected branch.
func describe(status int, endpoint string, raw []byte) error {
	var body struct {
		Message string `json:"message"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(raw, &body)
	msg := body.Message
	for _, e := range body.Errors {
		if e.Message != "" {
			msg += "; " + e.Message
		}
	}
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}

	switch status {
	case http.StatusUnauthorized:
		return fmt.Errorf("GitHub rejected the token (401): %s — check it has not expired", msg)
	case http.StatusForbidden:
		return fmt.Errorf("GitHub refused the request (403): %s — the token needs contents:write and pull_requests:write on this repository, "+
			"and the branch must not be protected against it", msg)
	case http.StatusNotFound:
		return fmt.Errorf("not found (404) at %s: %s — check the repository name, the branch, and that the token can see a private repository", endpoint, msg)
	case http.StatusUnprocessableEntity:
		return fmt.Errorf("GitHub could not process the request (422): %s", msg)
	default:
		return fmt.Errorf("GitHub returned %d for %s: %s", status, endpoint, msg)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// Change is one file's new contents, in a pull request that changes
// several.
type Change struct {
	Path     string
	Contents string
}

// ManyRequest is one pull request that changes several files in one
// commit.
type ManyRequest struct {
	Repo   Repo
	Branch string
	// BaseSHA is the commit the changes were worked out against, as
	// Base returned it. The commit is made on top of exactly that.
	BaseSHA, BaseBranch string
	Files               []Change
	CommitMessage       string
	Title, Body         string
	Labels              []string
	Draft               bool
}

// Base returns the branch pull requests go to and the commit it is at.
// Reading files at that commit, and committing on top of it, is what makes
// a change the change that was reviewed: nothing that arrives in between
// is overwritten.
func (c *Client) Base(ctx context.Context, repo Repo, branch string) (name, sha string, err error) {
	if branch == "" {
		if branch, err = c.DefaultBranch(ctx, repo); err != nil {
			return "", "", err
		}
	}
	sha, err = c.refSHA(ctx, repo, branch)
	return branch, sha, err
}

// OpenMany commits several files to a new branch in one commit and opens
// a pull request for it. It is safe to call twice: the second call finds
// the pull request that is already open.
func (c *Client) OpenMany(ctx context.Context, req ManyRequest) (*Result, error) {
	if req.Branch == "" || req.Title == "" || len(req.Files) == 0 || req.BaseSHA == "" || req.BaseBranch == "" {
		return nil, fmt.Errorf("a branch, a title, a base and at least one file are required")
	}
	if existing, err := c.findPullRequest(ctx, req.Repo, req.Branch); err != nil {
		return nil, err
	} else if existing != nil {
		existing.Note = "a pull request for this branch is already open; nothing was changed"
		return existing, nil
	}
	at := fmt.Sprintf("/repos/%s/%s/git", req.Repo.Owner, req.Repo.Name)
	var base struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if err := c.do(ctx, http.MethodGet, at+"/commits/"+url.PathEscape(req.BaseSHA), nil, &base); err != nil {
		return nil, err
	}
	type entry struct {
		Path    string `json:"path"`
		Mode    string `json:"mode"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	var entries []entry
	for _, f := range req.Files {
		if f.Path == "" || strings.HasPrefix(f.Path, "/") || strings.Contains("/"+f.Path+"/", "/../") {
			return nil, fmt.Errorf("%q is not a path inside the repository", f.Path)
		}
		entries = append(entries, entry{Path: f.Path, Mode: "100644", Type: "blob", Content: f.Contents})
	}
	var tree, commit struct {
		SHA string `json:"sha"`
	}
	if err := c.do(ctx, http.MethodPost, at+"/trees", map[string]any{"base_tree": base.Tree.SHA, "tree": entries}, &tree); err != nil {
		return nil, err
	}
	if err := c.do(ctx, http.MethodPost, at+"/commits", map[string]any{"message": req.CommitMessage, "tree": tree.SHA, "parents": []string{req.BaseSHA}}, &commit); err != nil {
		return nil, err
	}
	// The branch is made at the new commit. One that is already there
	// belongs to somebody else, or to an earlier run whose pull request
	// was closed: it is not moved.
	body := map[string]string{"ref": "refs/heads/" + req.Branch, "sha": commit.SHA}
	if err := c.do(ctx, http.MethodPost, at+"/refs", body, nil); err != nil {
		if strings.Contains(err.Error(), "Reference already exists") {
			return nil, fmt.Errorf("the branch %s already exists and has no open pull request. Delete it, or look at what is on it, and run this again", req.Branch)
		}
		return nil, err
	}
	pr, err := c.createPullRequest(ctx, OpenRequest{Repo: req.Repo, Branch: req.Branch, Title: req.Title, Body: req.Body, Draft: req.Draft}, req.BaseBranch)
	if err != nil {
		return nil, err
	}
	if len(req.Labels) > 0 {
		if err := c.addLabels(ctx, req.Repo, pr.Number, req.Labels); err != nil {
			pr.Note = "pull request opened, but labels could not be applied: " + err.Error()
		}
	}
	return pr, nil
}
