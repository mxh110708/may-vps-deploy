#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ "${VPS_PARAM_NFT_RELAY:-}" == true ]]; then
  if [[ "${VPS_PARAM_NFT_WRITE:-}" == true ]]; then
    [[ ! -L /var/lib/may-vps-manager && ! -L /var/lib/may-vps-manager/transaction.lock ]]
    install -d -o root -g root -m 0700 /var/lib/may-vps-manager
    exec 9>>/var/lib/may-vps-manager/transaction.lock
    flock -n 9
  fi
  [[ ! -e /var/lib/may-vps-manager/transaction.owner ]]
  may_firewall relay
else
  python3 -I -c "$VPS_NETWORK_EXTRAS"
fi
