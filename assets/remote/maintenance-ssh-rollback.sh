#!/usr/bin/env bash
set -euo pipefail
: "${VPS_PARAM_EXPECTED_BACKUP:?}"
if [[ -f "$VPS_PARAM_EXPECTED_BACKUP/rollback-executed" && ! -f /var/lib/may-vps-manager/transaction.owner ]]; then
  printf '%s\n' 'VPSMANAGER_SSH_MAINTENANCE_ROLLED_BACK'; exit 0
fi
[[ "$(cat /var/lib/may-vps-manager/transaction.owner)" == "$VPS_PARAM_EXPECTED_BACKUP" ]]
systemctl start may-vps-manager-ssh-maintenance-rollback.service
[[ -f "$VPS_PARAM_EXPECTED_BACKUP/rollback-executed" ]]
systemctl disable --now may-vps-manager-ssh-maintenance-rollback.timer >/dev/null
printf '%s\n' 'VPSMANAGER_SSH_MAINTENANCE_ROLLED_BACK'
