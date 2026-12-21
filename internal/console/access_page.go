package console

import (
	"encoding/json/v2"
	"html/template"
	"io"
	"net/http"
)

func (a *accessReview) handle(w http.ResponseWriter, r *http.Request, user principal, authorized func() bool) int {
	switch r.Method {
	case "GET":
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.store.blocked {
			return 503
		}
		if !authorized() {
			return 403
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'sha256-"+hash(accessScript)+"'; style-src 'sha256-"+hash(accessStyle)+"'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		err := accessPage.Execute(w, struct {
			Log               accessLog
			Head, Actor       string
			Requester, Staged bool
			Pending           *accessEvent
			Roles             map[string]string
		}{a.log, a.head, user.ID, user.ID == a.policy.Requester, a.staged, a.pending(), a.roles})
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		return 0
	case "POST":
		if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "https://"+r.Host ||
			len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
			len(r.Header.Values("X-Krino-Intent")) != 1 || r.Header.Get("X-Krino-Intent") != "access" {
			return 403
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		if err != nil {
			return 413
		}
		if len(r.Trailer) != 0 || !authorized() {
			return 403
		}
		var change accessChange
		if json.Unmarshal(body, &change, json.RejectUnknownMembers(true)) != nil {
			return 400
		}
		if (change.Action == "request") != (user.ID == a.policy.Requester) {
			return 403
		}
		switch a.commit(user.ID, change, authorized) {
		case nil:
			w.WriteHeader(204)
			return 0
		case errStore:
			return 503
		case errAuthorization:
			return 403
		default:
			return 409
		}
	default:
		return 405
	}
}

const accessScript = `for (const button of document.querySelectorAll('button')) {
 button.addEventListener('click', async () => {
  const row = button.closest('tr');
  const status = document.querySelector('#status');
  const role = row.querySelector('select')?.value || row.dataset.role;
  const account = row.dataset.account;
  if (!confirm(button.textContent + ' · ' + account + ' → ' + role + '?')) return;
  for (const b of document.querySelectorAll('button')) b.disabled = true;
  status.textContent = 'Saving decision…';
  try {
   const result = await fetch('/access', {method:'POST',redirect:'error',
    headers:{'Content-Type':'application/json','X-Krino-Intent':'access'},
    body:JSON.stringify({head:document.body.dataset.head,account,role,action:button.value})});
   if (result.status === 204) { location.reload(); return; }
   status.textContent = result.status === 409 ? 'The change is stale, expired or invalid. Refresh before retrying.' :
    result.status === 403 ? 'Access denied. Check your sign-in and administrator assignment.' :
    'Unable to save. Check service health and reload the history.';
  } catch { status.textContent = 'Connection lost. Reload the history to verify the outcome.'; }
 });
}`

const accessStyle = `:root{color-scheme:light dark;--ink:#173045;--accent:#076860;--line:#cfdee2;--panel:#fff;--bg:#f4f8fa;--quiet:#476076;--label:#f0f6f6;font:1rem/1.55 system-ui;color:var(--ink);background:var(--bg)}
@media(prefers-color-scheme:dark){:root{--ink:#e7eff5;--accent:#75ddca;--line:#405463;--panel:#182734;--bg:#11202b;--quiet:#bfd0db;--label:#233a46}}
body{margin:1.65rem auto;max-width:52rem;padding:0 1rem;overflow-wrap:anywhere}
nav{display:flex;align-items:center;gap:1rem}nav strong{margin-right:auto;color:var(--accent);letter-spacing:.16em}
a{color:var(--accent);text-underline-offset:.2rem}
h1,h2,p{margin:.6rem 0}h1{font-size:1.85rem;letter-spacing:-.025em}h2{margin-top:1.5rem;font-size:1.2rem}
main{margin-top:1rem;padding:1rem 2rem 1.5rem;background:var(--panel);border:1px solid var(--line);border-radius:1rem}
p,li{color:var(--quiet)}table{border-collapse:collapse;width:100%;margin-top:1rem}th,td{text-align:left;border-bottom:1px solid var(--line);padding:.65rem}
th{background:var(--label);font-size:.9rem}button,select{font:inherit;border:1px solid var(--line);border-radius:.4rem;min-height:2.75rem;padding:.4rem .75rem;margin:.15rem;color:var(--ink);background:var(--panel)}
button{cursor:pointer;font-weight:600}button:not([value=decline]){color:var(--panel);background:var(--accent);border-color:var(--accent)}button:disabled{opacity:.6}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}code{user-select:all}#status{font-weight:600}
@media(max-width:36rem){body{margin:1rem auto;padding:0 .65rem}main{padding:.5rem .75rem 1rem}td,th{padding:.5rem .25rem}table{table-layout:fixed}td:last-child,th:last-child{width:38%}button,select{max-width:100%;padding:.25rem;margin:.15rem 0}nav{gap:.7rem}ol{padding-left:1.3rem}}`

var accessPage = template.Must(template.New("access").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Access review · Krino</title><style>` + accessStyle + `</style></head>
<body data-head="{{.Head}}"><nav><strong>KRINO</strong><a href="/">Assessment</a> <a href="/access">Refresh</a></nav>
<main><h1>Access review</h1><p>{{.Log.Tenant}} · {{.Actor}} · {{if .Requester}}Requester{{else}}Reviewer{{end}}</p>
<p>Changes require a separate review and an operator restart with the approved digest. Use emergency suspension for immediate removal.</p>
<p id="status" role="status"></p><noscript>Enable JavaScript for decisions.</noscript>
{{if .Staged}}<h2>Approved, awaiting activation</h2><p>Verify the history and compare this SHA-256 digest with the private file before updating the protected configuration.</p><code>{{.Head}}</code>
{{else if .Pending}}<h2>Pending review</h2>
<p>Review within 24 hours. Decline expired requests.</p>
<table><thead><tr><th>Account</th><th>Requested role</th><th>Decision</th></tr></thead>
<tr data-account="{{.Pending.Account}}" data-role="{{.Pending.Role}}"><td>{{.Pending.Account}}</td><td>{{.Pending.Role}}</td><td>{{if .Requester}}Awaiting reviewer{{else}}<button value="approve">Approve</button><button value="decline">Decline</button>{{end}}</td></tr></table>
{{else}}<p>No pending change.</p>{{end}}
<h2>Current access</h2><p>Inactive accounts cannot sign in. Viewers can read assessments. Analysts can also submit review requests and assignments.</p>
<table><thead><tr><th>Account</th><th>Current role</th>{{if and .Requester (not .Staged) (not .Pending)}}<th>New role</th>{{end}}</tr></thead>
{{range $id,$role:=.Roles}}<tr data-account="{{$id}}"><td>{{$id}}</td><td>{{$role}}</td>
{{if and $.Requester (not $.Staged) (not $.Pending)}}<td><select aria-label="New role for {{$id}}">{{if ne $role "viewer"}}<option>viewer</option>{{end}}{{if ne $role "analyst"}}<option>analyst</option>{{end}}{{if ne $role "inactive"}}<option>inactive</option>{{end}}</select><button value="request">Request</button></td>{{end}}</tr>{{end}}</table>
<h2>History</h2><ol>{{range .Log.Events}}<li>{{.At.UTC.Format "2006-01-02 15:04 UTC"}} · {{.Actor}} · {{.Action}} · {{.Account}} → {{.Role}}</li>{{else}}<li>No decisions recorded.</li>{{end}}</ol></main><script>` + accessScript + `</script></body></html>`))
