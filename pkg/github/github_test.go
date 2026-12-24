package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// recorder captures every call, so a test can assert what was *not* done as
// well as what was.
type recorder struct {
	calls   []string
	bodies  map[string]map[string]any
	handler func(w http.ResponseWriter, r *http.Request) bool
}

func newServer(t *testing.T, rec *recorder) (*Client, *httptest.Server) {
	t.Helper()
	rec.bodies = map[string]map[string]any{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path
		rec.calls = append(rec.calls, key+queryOf(r))

		if r.Body != nil {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body != nil {
				rec.bodies[key] = body
			}
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}
		if rec.handler != nil && rec.handler(w, r) {
			return
		}

		switch {
		case r.Method == "GET" && r.URL.Path == "/repos/acme/app":
			_, _ = w.Write([]byte(`{"default_branch":"main"}`))
		case r.Method == "GET" && r.URL.Path == "/repos/acme/app/pulls":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/repos/acme/app/git/ref/heads/"):
			_, _ = w.Write([]byte(`{"object":{"sha":"basesha"}}`))
		case r.Method == "POST" && r.URL.Path == "/repos/acme/app/git/refs":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/repos/acme/app/contents/"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"commit":{"sha":"newsha"}}`))
		case r.Method == "POST" && r.URL.Path == "/repos/acme/app/pulls":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":7,"html_url":"https://github.com/acme/app/pull/7"}`))
		case r.Method == "POST" && strings.Contains(r.URL.Path, "/labels"):
			_, _ = w.Write([]byte(`[]`))
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/repos/acme/app/contents/"):
			body := map[string]any{
				"type": "file", "sha": "blobsha",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte("FROM base:1.0\nCOPY . /app\n")),
			}
			_ = json.NewEncoder(w).Encode(body)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"no route in test server"}`))
		}
	}))
	t.Cleanup(srv.Close)

	c, err := New("test-token", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func queryOf(r *http.Request) string {
	if r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}

func request() OpenRequest {
	repo, _ := ParseRepo("acme/app")
	return OpenRequest{
		Repo:          repo,
		Branch:        "krino/rebase-20260916-0900",
		Path:          "Containerfile",
		Contents:      "FROM base@sha256:bbb\nCOPY . /app\n",
		CommitMessage: "Rebuild on base@sha256:bbb",
		ExpectedSHA:   "blobsha",
		Title:         "Rebuild on base: clears 51 finding(s)",
		Body:          "**Clears 51 finding(s), introduces 0.**",
		Labels:        []string{"krino/autofix"},
	}
}

func TestOpeningAPullRequestFollowsTheExpectedSteps(t *testing.T) {
	rec := &recorder{}
	c, _ := newServer(t, rec)

	res, err := c.Open(context.Background(), request())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || res.Number != 7 || res.URL == "" {
		t.Fatalf("result = %+v", res)
	}
	joined := strings.Join(rec.calls, " | ")
	for _, want := range []string{
		"GET /repos/acme/app/pulls",
		"POST /repos/acme/app/git/refs",
		"PUT /repos/acme/app/contents/Containerfile",
		"POST /repos/acme/app/pulls",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing call %q in: %s", want, joined)
		}
	}
}

func TestItNeverMergesApprovesOrForcePushes(t *testing.T) {
	rec := &recorder{}
	c, _ := newServer(t, rec)
	if _, err := c.Open(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	for _, call := range rec.calls {
		lower := strings.ToLower(call)
		for _, forbidden := range []string{"/merge", "/reviews", "/approve", "delete "} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("the integration made a %q call: a tool that can merge its own changes cannot safely hold a token", call)
			}
		}
		if strings.HasPrefix(call, "PATCH /repos/acme/app/git/refs") {
			t.Fatalf("the integration moved an existing ref: %s", call)
		}
	}
}

func TestTheCommitIsConditionedOnTheFileItWasComputedAgainst(t *testing.T) {
	rec := &recorder{}
	c, _ := newServer(t, rec)
	if _, err := c.Open(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	body := rec.bodies["PUT /repos/acme/app/contents/Containerfile"]
	if body["sha"] != "blobsha" {
		t.Fatalf("commit body = %v, want the blob sha so a concurrent edit is not overwritten", body)
	}
	if body["branch"] != "krino/rebase-20260916-0900" {
		t.Fatalf("commit targeted %v, not the new branch", body["branch"])
	}
}

func TestAConcurrentEditIsRefusedWithAnExplanation(t *testing.T) {
	rec := &recorder{handler: func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "PUT" && strings.Contains(r.URL.Path, "/contents/") {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"Containerfile does not match 6dcd4ce"}`))
			return true
		}
		return false
	}}
	c, _ := newServer(t, rec)

	_, err := c.Open(context.Background(), request())
	if err == nil {
		t.Fatal("a stale write succeeded")
	}
	if !strings.Contains(err.Error(), "changed in the repository") {
		t.Fatalf("error = %v, want it to explain that somebody else's work was not overwritten", err)
	}
}

func TestASecondRunFindsTheExistingPullRequestRatherThanFilingAnother(t *testing.T) {
	rec := &recorder{handler: func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "GET" && r.URL.Path == "/repos/acme/app/pulls" {
			_, _ = w.Write([]byte(`[{"number":7,"html_url":"https://github.com/acme/app/pull/7","state":"open"}]`))
			return true
		}
		return false
	}}
	c, _ := newServer(t, rec)

	res, err := c.Open(context.Background(), request())
	if err != nil {
		t.Fatal(err)
	}
	if res.Created {
		t.Fatal("filed a duplicate pull request")
	}
	if res.Number != 7 || !strings.Contains(res.Note, "already open") {
		t.Fatalf("result = %+v", res)
	}
	for _, call := range rec.calls {
		if strings.HasPrefix(call, "POST /repos/acme/app/pulls") || strings.HasPrefix(call, "PUT ") {
			t.Fatalf("a second run still wrote: %s", call)
		}
	}
}

func TestTheBodyCarriesAMarkerForLaterRuns(t *testing.T) {
	rec := &recorder{}
	c, _ := newServer(t, rec)
	if _, err := c.Open(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	body, _ := rec.bodies["POST /repos/acme/app/pulls"]["body"].(string)
	if !strings.Contains(body, Marker) {
		t.Fatalf("pull request body has no marker:\n%s", body)
	}
	if strings.Contains(body, "test-token") {
		t.Fatal("the token reached the pull request body")
	}
}

func TestPermissionProblemsSayWhichPermission(t *testing.T) {
	rec := &recorder{handler: func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" && r.URL.Path == "/repos/acme/app/git/refs" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			return true
		}
		return false
	}}
	c, _ := newServer(t, rec)

	_, err := c.Open(context.Background(), request())
	if err == nil || !strings.Contains(err.Error(), "contents:write") {
		t.Fatalf("error = %v, want the required scopes named", err)
	}
}

func TestABadTokenIsReportedAsSuchAndNeverEchoed(t *testing.T) {
	rec := &recorder{}
	c, _ := newServer(t, rec)
	c.Token = "wrong-token"

	_, err := c.Open(context.Background(), request())
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "wrong-token") {
		t.Fatal("the token appeared in an error message")
	}
}

func TestReadingTheFileFromTheRepositoryRatherThanADisk(t *testing.T) {
	rec := &recorder{}
	c, _ := newServer(t, rec)
	repo, _ := ParseRepo("acme/app")

	f, err := c.GetFile(context.Background(), repo, "Containerfile", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.Contents, "FROM base:1.0") || f.SHA != "blobsha" {
		t.Fatalf("file = %+v", f)
	}
}

func TestRepoParsing(t *testing.T) {
	for _, in := range []string{"acme/app", "acme/app.git", " acme/app "} {
		r, err := ParseRepo(in)
		if err != nil || r.Owner != "acme" || r.Name != "app" {
			t.Fatalf("ParseRepo(%q) = %+v %v", in, r, err)
		}
	}
	for _, bad := range []string{"", "acme", "/app", "acme/"} {
		if _, err := ParseRepo(bad); err == nil {
			t.Fatalf("ParseRepo(%q) accepted a malformed repository", bad)
		}
	}
}

func TestAMissingTokenIsAClearErrorNotAFailedCall(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	if _, err := New("", ""); err == nil || !strings.Contains(err.Error(), "GITHUB_TOKEN") {
		t.Fatalf("error = %v, want it to name where a token comes from", err)
	}
}

func manyHandler(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case r.Method == "GET" && r.URL.Path == "/repos/acme/app/git/commits/basesha":
		_, _ = w.Write([]byte(`{"sha":"basesha","tree":{"sha":"basetree"}}`))
	case r.Method == "POST" && r.URL.Path == "/repos/acme/app/git/trees":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sha":"newtree"}`))
	case r.Method == "POST" && r.URL.Path == "/repos/acme/app/git/commits":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sha":"newcommit"}`))
	default:
		return false
	}
	return true
}

func many() ManyRequest {
	repo, _ := ParseRepo("acme/app")
	return ManyRequest{Repo: repo, Branch: "krino/fix-libraries-1a2b3c4d", BaseSHA: "basesha", BaseBranch: "main",
		Files:         []Change{{Path: "requirements.txt", Contents: "urllib3==1.26.19\n"}, {Path: "web/package.json", Contents: "{}\n"}},
		CommitMessage: "Update 2 libraries", Title: "Update 2 libraries to close 5 vulnerabilities", Body: "body", Labels: []string{"krino/fix"}}
}

// Several files go up as one commit, made on top of exactly the commit the
// changes were worked out against, on a branch of its own.
func TestSeveralFilesGoUpAsOneCommit(t *testing.T) {
	rec := &recorder{handler: manyHandler}
	c, _ := newServer(t, rec)
	name, sha, err := c.Base(context.Background(), many().Repo, "")
	if err != nil || name != "main" || sha != "basesha" {
		t.Fatalf("base = %s %s %v", name, sha, err)
	}
	res, err := c.OpenMany(context.Background(), many())
	if err != nil || !res.Created || res.Number != 7 {
		t.Fatalf("%+v %v", res, err)
	}
	tree := rec.bodies["POST /repos/acme/app/git/trees"]
	entries, _ := tree["tree"].([]any)
	if tree["base_tree"] != "basetree" || len(entries) != 2 {
		t.Fatalf("tree = %v", tree)
	}
	first := entries[0].(map[string]any)
	if first["path"] != "requirements.txt" || first["mode"] != "100644" || first["type"] != "blob" || first["content"] != "urllib3==1.26.19\n" {
		t.Errorf("entry = %v", first)
	}
	commit := rec.bodies["POST /repos/acme/app/git/commits"]
	if commit["tree"] != "newtree" || len(commit["parents"].([]any)) != 1 || commit["parents"].([]any)[0] != "basesha" {
		t.Errorf("commit = %v", commit)
	}
	if ref := rec.bodies["POST /repos/acme/app/git/refs"]; ref["ref"] != "refs/heads/krino/fix-libraries-1a2b3c4d" || ref["sha"] != "newcommit" {
		t.Errorf("ref = %v", ref)
	}
	if pr := rec.bodies["POST /repos/acme/app/pulls"]; pr["head"] != "krino/fix-libraries-1a2b3c4d" || pr["base"] != "main" || !strings.Contains(pr["body"].(string), Marker) {
		t.Errorf("pull request = %v", pr)
	}
	// It writes to its own branch and nowhere else, and merges nothing.
	for _, call := range rec.calls {
		lower := strings.ToLower(call)
		if strings.Contains(lower, "/merge") || strings.Contains(lower, "/contents/") && strings.HasPrefix(call, "PUT") || strings.HasPrefix(call, "PATCH") || strings.HasPrefix(call, "DELETE") {
			t.Errorf("it made a %q call", call)
		}
	}
}

func TestABranchThatIsAlreadyThereIsNotMoved(t *testing.T) {
	rec := &recorder{handler: func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" && r.URL.Path == "/repos/acme/app/git/refs" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"message":"Reference already exists"}`))
			return true
		}
		return manyHandler(w, r)
	}}
	c, _ := newServer(t, rec)
	if _, err := c.OpenMany(context.Background(), many()); err == nil || !strings.Contains(err.Error(), "already exists and has no open pull request") {
		t.Fatalf("err = %v", err)
	}
	for _, call := range rec.calls {
		if strings.HasPrefix(call, "PATCH") || strings.HasPrefix(call, "POST /repos/acme/app/pulls") {
			t.Errorf("it went on after finding the branch taken: %s", call)
		}
	}
	// A path that would leave the repository is refused before anything
	// is sent.
	bad := many()
	bad.Files = []Change{{Path: "../outside", Contents: "x"}}
	rec.calls = nil
	if _, err := c.OpenMany(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "not a path inside the repository") {
		t.Errorf("err = %v", err)
	}
	for _, call := range rec.calls {
		if strings.HasPrefix(call, "POST") {
			t.Errorf("something was sent: %s", call)
		}
	}
}
