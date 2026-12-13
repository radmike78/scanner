#!/usr/bin/env bash
set -euo pipefail
[[ $# == 4 && ( $1 == kubernetes || $1 == openshift ) ]] || exit 2
[[ "$2" =~ ^sha256:[a-f0-9]{64}$ && ! "$2" =~ ^sha256:0{64}$ ]] || exit 2
[[ "$4" =~ ^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$ ]] || exit 2
python3 -B - "$3" <<'PY'
import ipaddress, sys
ip = ipaddress.IPv4Address(sys.argv[1])
if not any(ip in ipaddress.ip_network(net) for net in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
    sys.exit("private database IPv4 address required")
PY
rendered=$(kustomize build "deploy/platform/$1")
rendered=${rendered//sha256:REQUIRED_IMAGE_DIGEST/$2}
rendered=${rendered//REQUIRED_DB_IP/$3}
rendered=${rendered//REQUIRED_JOB/$4}
[[ "$rendered" != *REQUIRED_* ]]
printf '%s\n' "$rendered"
