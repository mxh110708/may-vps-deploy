#!/usr/bin/env bash
set -euo pipefail
: "${VPS_PARAM_CONFIRM:?}"
[[ "$VPS_PARAM_CONFIRM" == 'WIPE-REMOTE-BACKUPS' ]]
install -d -m 0700 /var/lib/may-vps-manager
exec 9>/var/lib/may-vps-manager/transaction.lock
flock -n 9 || exit 1
[[ ! -f /var/lib/may-vps-manager/transaction.owner ]]
if systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.timer; then exit 1; fi
if systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.service; then exit 1; fi
if systemctl is-active --quiet may-vps-manager-ssh-maintenance-rollback.timer; then exit 1; fi
if systemctl is-active --quiet may-vps-manager-ssh-maintenance-rollback.service; then exit 1; fi
root=/root/may-vps-manager-backups
if [[ -d "$root" ]]; then
  resolved="$(readlink -f "$root")"; [[ "$resolved" == /root/may-vps-manager-backups ]]; rm -rf -- "$resolved"
fi
rm -f /etc/systemd/system/may-vps-manager-protocol-migration-rollback.timer /etc/systemd/system/may-vps-manager-protocol-migration-rollback.service /usr/local/libexec/may-vps-manager-protocol-migration-rollback
systemctl daemon-reload
printf '%s\n' 'VPSMANAGER_DECOMMISSION_FINALIZED'
