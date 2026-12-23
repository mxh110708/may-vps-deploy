#!/usr/bin/env bash
set -euo pipefail
python3 -c "$VPS_WIREGUARD_PROGRAM" apply
printf '%s\n' VPSMANAGER_WIREGUARD_APPLIED
