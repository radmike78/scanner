# Working in this repository

## Merging to main

Work on a development branch. When the work is tested and validated, merge
it to `main` and push, without asking first. Report afterwards what was
merged.

"Tested and validated" means all of these pass on the branch:

- `make lint`
- `go test ./...`
- `go test -race` on the packages that changed
- `scripts/check_gosec.sh`, with no new exceptions
- when a page in the browser changed, a run of it in a real browser

If any of them fails, do not merge. Say what failed.

Ask before merging, even when everything passes, if the change includes a
decision the owner has not made: a new dependency, for example, or a change
to who may do what.

How to merge:

```sh
git fetch origin main
git checkout -B main origin/main
git merge --ff-only BRANCH
make lint && go test ./...
git push origin main
git checkout BRANCH
```

Fast-forward only. If `main` has moved and the branch no longer
fast-forwards, stop and say so. Do not open a pull request unless asked.
