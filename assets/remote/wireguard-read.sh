#!/usr/bin/env bash
set -euo pipefail
python3 -c "$VPS_WIREGUARD_PROGRAM" read
printf '%s\n' VPSMANAGER_WIREGUARD_READ
