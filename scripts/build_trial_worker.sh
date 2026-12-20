#!/usr/bin/env bash
# Assemble a closed exercise worker using an approved, preloaded Linux toolchain.
# The toolchain image contains the offline Maven and wheel inputs. No host
# checkout, credentials, project repositories or arbitrary build files are copied.
set -euo pipefail
umask 077
[[ $# == 1 && $1 =~ ^[a-f0-9]{64}$ ]] || { echo 'Expected an approved local base image ID' >&2; exit 1; }
[[ $(id -u) != 0 && $(podman info --format '{{.Host.Security.Rootless}}') == true ]]
root=$(git rev-parse --show-toplevel)
cd "$root"
revision=$(git rev-parse HEAD)
[[ $(podman image inspect "$1" --format '{{.Id}}') == "$1" ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work"/{source,context}
git archive "$revision" go.mod go.sum pkg internal cmd scripts deploy/automation/image | tar -xf - -C "$work/source"
cd "$work/source"
export GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 GOPROXY=off GOOS=linux GOARCH=amd64
go mod verify
go build -mod=readonly -trimpath -o ../context/worker ./cmd/krino-trial
go build -mod=readonly -trimpath -o ../context/java-replay ./scripts/java_replay
go test -mod=readonly -trimpath -c -o ../context/plan.test ./pkg/plan
go test -mod=readonly -trimpath -c -o ../context/kube.test ./pkg/kube
mkdir -p ../context/{scripts,deploy/automation/image}
cp scripts/{application_build.py,dependency_build.py,gradle_import.py,java_build.py,project_resolve.py,java_project.py,maven_project_worker.py,java_trial.py,java_compile.java,java_resolve.java,node_isolation.py,node_trial.py,node_resolve.py,node_content.cjs,node_cache.cjs,pep621.py,pep621_trial.py} ../context/scripts/
cp deploy/automation/image/{provider,pythonlock}.py ../context/deploy/automation/image/
cd ../context
chmod 0555 java-replay worker *.test
chmod -R a+rX scripts deploy
cat >Containerfile <<'CONTAINER'
FROM scratch
WORKDIR /opt/krino
COPY worker java-replay plan.test kube.test ./
COPY scripts ./scripts
COPY deploy ./deploy
USER 70:70
ENTRYPOINT ["/opt/krino/worker"]
CMD []
CONTAINER
podman build --pull=never --network=none --from "$1" --label io.krino.local-evaluation=v1 \
    --label "io.krino.trial=$revision" --iidfile ../worker.id .
id=$(sed 's/^sha256://' ../worker.id)
[[ $id =~ ^[a-f0-9]{64}$ ]]
echo "Run ./quickstart.sh demo --trial-image $id"
