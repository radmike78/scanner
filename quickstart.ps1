# Experimental Windows Podman Machine launcher. Keep the host execution policy.
$ErrorActionPreference = 'Stop'
& py -3 -IB (Join-Path $PSScriptRoot 'deploy/evaluation/machine.py') @args
exit $LASTEXITCODE
