#!/usr/bin/env bash
set -euo pipefail

: "${VPS_PARAM_SOURCE_ROLE:?}"
: "${VPS_PARAM_EXPECTED_BACKUP:?}"
case "$VPS_PARAM_SOURCE_ROLE" in RealityEntry|AnyTlsEntry|ShadowsocksLanding|MonitorOnly) ;; *) exit 1 ;; esac
[[ "$VPS_PARAM_EXPECTED_BACKUP" =~ ^/root/may-vps-manager-backups/[0-9]{8}-[0-9]{6}/protocol-lifecycle$ ]]
if [[ -f "$VPS_PARAM_EXPECTED_BACKUP/rollback-executed" && ! -f /var/lib/may-vps-manager/transaction.owner ]]; then
  exec 9>/var/lib/may-vps-manager/transaction.lock
  flock -n 9 || exit 1
  [[ ! -e /var/lib/may-vps-manager/transaction.owner ]]
  if systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.timer; then
    unit=/etc/systemd/system/may-vps-manager-protocol-migration-rollback.service
    [[ -f "$unit" && ! -L "$unit" ]]
    grep -Fxq "ExecStart=/usr/local/libexec/may-vps-manager-protocol-migration-rollback $VPS_PARAM_EXPECTED_BACKUP --transaction" "$unit"
    ! systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.service
    systemctl disable --now may-vps-manager-protocol-migration-rollback.timer >/dev/null
    ! systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.timer
  fi
  printf '%s\n' 'VPSMANAGER_MIGRATION_ROLLBACK_OK'; exit 0
fi
[[ "$(cat /var/lib/may-vps-manager/transaction.owner)" == "$VPS_PARAM_EXPECTED_BACKUP" ]]
systemctl start may-vps-manager-protocol-migration-rollback.service
! systemctl is-failed --quiet may-vps-manager-protocol-migration-rollback.service
[[ -f "$VPS_PARAM_EXPECTED_BACKUP/rollback-executed" ]]
systemctl disable --now may-vps-manager-protocol-migration-rollback.timer >/dev/null 2>&1 || true
printf '%s\n' 'VPSMANAGER_MIGRATION_ROLLBACK_OK'
