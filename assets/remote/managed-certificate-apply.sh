#!/usr/bin/env bash
set -euo pipefail
: "${VPS_PARAM_EXPECTED_TRANSACTION:?}"
python3 -c "$VPS_CERTIFICATE_PROGRAM" apply
printf '%s\n' VPSMANAGER_CERTIFICATE_APPLIED
