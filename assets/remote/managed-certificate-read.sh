#!/usr/bin/env bash
set -euo pipefail
python3 -c "$VPS_CERTIFICATE_PROGRAM" read
printf '%s\n' VPSMANAGER_CERTIFICATE_READ
