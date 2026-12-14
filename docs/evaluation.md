# Local evaluation operations

Use the [quickstart](../README.md#try-krino-locally) on a single-user Linux
workstation. The profile runs exactly the checkout's committed HEAD. Uncommitted
source and untracked files are excluded from the build. Trust the checkout
before running scripts. There is one evaluation per Linux account.

## What starts

1. The launcher checks local rootless Podman, user mappings, resource
   delegation, storage and the requested loopback port. It builds both
   image targets from an allowlisted Git archive on first use or a new commit.
2. The network-isolated database container starts PostgreSQL 17 on a private
   Unix socket. Peer authentication maps its local user to setup, manager,
   worker and reader logins. These roles share a trust boundary in this
   synthetic deployment. The worker runs once per new sample. The application
   verifies the stored snapshot against the supplied data, including partial
   results, before publishing it to the exchange volume.
3. A separate scratch image serves the dashboard with a read-only exchange
   mount. It has no database mount, platform credentials, customer input or
   management endpoints. Both containers use UID 70, read-only root filesystems,
   dropped capabilities, no new privileges and CPU, PID and memory limits.
   The web service binds only to IPv4 loopback on the host. Use the exact
   localhost name in the browser.
4. The launcher checks database readiness and waits for HTTP 204 from the
   initialized application. Its per-start random key is held in a private
   directory on tmpfs. The key is displayed only on an interactive terminal.
   Never share terminal recordings. Cookies use the browser's secure localhost
   exception. Do not proxy the application, share a workstation with untrusted
   users or forward the port.

The database and exchange use named volumes `krino-eval-data` and
`krino-eval-exchange`. A repeated start keeps an already healthy instance.
Use `./quickstart.sh stop` and start again to rotate the key. Status returns
nonzero if either service is unavailable. If PostgreSQL goes down, the
already loaded sample remains static until restart. Run `./quickstart.sh`
to recover. A corrupt database or mismatched snapshot prevents fresh startup.
Use `reset --yes` only when the data can be discarded. Uninstall leaves shared
base images and build cache intact. For a busy port, check
`podman port krino-eval-web` and choose a free unprivileged port. If Podman
reports missing mappings or cgroup delegation, ask the host administrator to
provision those prerequisites and start a new login session.

## Reproduce the checks

Run these in a clean clone on a **disposable** account. The lifecycle test
intentionally invalidates one synthetic job reference, tests failure handling,
resets the evaluation and uninstalls it. It refuses existing evaluation data.

```sh
scripts/test_evaluation.sh
go test -race ./cmd/krino-eval ./internal/console
```

For browser checks on a running instance, use a CPython 3.12 Linux x86-64
virtual environment outside the checkout with the pinned test dependencies.

```sh
python3.12 -m venv "$HOME/krino-browser"
"$HOME/krino-browser/bin/python" -m pip install --require-hashes --only-binary=:all: -r scripts/evaluation-browser-requirements.txt
"$HOME/krino-browser/bin/python" -IB scripts/evaluation_browser.py --sandbox --chromium /usr/bin/google-chrome
```

Pass `--capture` to refresh the two README screenshots from synthetic data.
The hosted evaluation workflow runs these browser checks inside the lifecycle
test without capture or artifact upload. It uses the runner's installed Chrome.
Test-only dependencies are Playwright (Apache-2.0), greenlet (MIT and PSF-2.0),
pyee (MIT) and typing-extensions (PSF-2.0). They are absent from both images.
The [Containerfile](../deploy/evaluation/Containerfile) pins the official Go
builder and PostgreSQL Alpine images by manifest digest. Existing Go modules
are checked against go.sum. No image redistribution or production signing
is authorized. Review Alpine component notices, Go and PostgreSQL licensing
and [integration policy](third-party-integration-policy.md) before redistribution.

## Scope

The rehearsal, historical false-positive example, runtime context and draft
control actions are synthetic. The saved scanner records have no live feed
or workload provenance. Missing evidence remains visible. The CLI and
certificate-authenticated platform are separate workflows. All 17
[administrator gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates)
remain separate, including actual concurrent Trivy, Clair, Grype and native
Krino workload assessment, detection accuracy and performance evidence.
