#!/usr/bin/env bash
# Only on a disposable Linux rootless runner. No registry targets or reports.
set -euo pipefail
test "$(id -u)" != 0
db=krino-eval-clair-db
app=krino-eval-clair
for c in "$db" "$app"; do
    if podman container exists "$c"; then exit 1; fi
done
for v in krino-eval-clair-data krino-eval-clair-socket; do
    if podman volume exists "$v"; then exit 1; fi
done
./quickstart.sh clair start
./quickstart.sh clair status
first=$(podman inspect --format '{{.Id}}' "$app")
./quickstart.sh clair start
test "$first" = "$(podman inspect --format '{{.Id}}' "$app")"
for c in "$db" "$app"; do
    test -z "$(podman port "$c")"
    test "$(podman inspect --format '{{.Config.User}}' "$c")" = '70:70'
    test "$(podman inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$c")" = true
done
query() {
    podman exec "$db" psql -XAt -h /var/run/postgresql -U clair -d "$1" -c "$2"
}
for database in matcher indexer; do
    test "$(query "$database" "SELECT count(*) FROM pg_tables WHERE schemaname='public'")" -gt 0
done
test "$(query matcher 'SELECT rolsuper FROM pg_roles WHERE rolname=current_user')" = f
query matcher 'CREATE TABLE krino_restart_check (id int)'
./quickstart.sh clair stop
if ./quickstart.sh clair status; then exit 1; fi
./quickstart.sh clair start
test "$(query matcher 'SELECT count(*) FROM krino_restart_check')" = 0
./quickstart.sh clair uninstall --yes
for v in krino-eval-clair-data krino-eval-clair-socket; do
    if podman volume exists "$v"; then exit 1; fi
done
echo 'Isolated Clair readiness, migrations and persistence passed'
