#!/usr/bin/env bash
# Explicit compensation of this tunnel's snapshot, including a participant whose
# commit acknowledgement was lost. Never use another controller's transaction.
set -euo pipefail
: "${VPS_PARAM_EXPECTED_BACKUP:?}" "${VPS_PARAM_CONTROL_TASK_ID:?}" "${VPS_PARAM_WIREGUARD_PAIR_ID:?}"
backup="$VPS_PARAM_EXPECTED_BACKUP"
[[ "$backup" =~ ^/root/may-vps-manager-backups/[0-9]{8}-[0-9]{6}/protocol-lifecycle$ ]]
[[ "$VPS_PARAM_CONTROL_TASK_ID" =~ ^[a-f0-9]{32}$ && "$VPS_PARAM_WIREGUARD_PAIR_ID" =~ ^[a-f0-9]{32}$ ]]
[[ ! -L "$backup" && "$(readlink -f "$backup")" == "$backup" ]]
exec 9>/var/lib/may-vps-manager/transaction.lock
flock -w 30 9 || exit 1
[[ "$(cat "$backup/control-task-id")" == "$VPS_PARAM_CONTROL_TASK_ID" ]]
[[ "$(cat "$backup/wireguard-pair-id")" == "$VPS_PARAM_WIREGUARD_PAIR_ID" ]]
components="$(cat "$backup/components")"
[[ "$components" == WireGuardTunnel || "$components" == WireGuardTunnel,Firewall ]]
for file in wireguard-pair-rollback wireguard-pair-rollback.sha256; do [[ -f "$backup/$file" && ! -L "$backup/$file" ]]; done
(cd "$backup" && sha256sum -c wireguard-pair-rollback.sha256 >/dev/null)
owner=/var/lib/may-vps-manager/transaction.owner
[[ ! -e "$owner" || "$(cat "$owner")" == "$backup" ]]
# An active timer must belong to this exact snapshot. Do not disable a new one.
for unit in may-vps-manager-ssh-maintenance-rollback.timer may-vps-manager-ssh-maintenance-rollback.service; do
  ! systemctl is-active --quiet "$unit" || exit 1
done
if systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.timer; then
  [[ "$(systemctl show -p ExecStart --value may-vps-manager-protocol-migration-rollback.service)" == *"$backup --transaction"* ]]
fi
! systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.service || exit 1
if [[ ! -e "$backup/wireguard-pair-rollback-complete" ]]; then
  printf '%s\n' "$backup" > "$owner"
  chmod 0600 "$owner"
  touch "$backup/wireguard-pair-compensating"
  export VPS_TRANSACTION_LOCK_HELD=true
  bash "$backup/wireguard-pair-rollback" "$backup"
  touch "$backup/wireguard-pair-rollback-complete"
fi
[[ -f "$backup/rollback-executed" ]]
systemctl disable --now may-vps-manager-protocol-migration-rollback.timer >/dev/null 2>&1 || true
! systemctl is-active --quiet may-vps-manager-protocol-migration-rollback.timer || exit 1
[[ ! -e "$owner" || "$(cat "$owner")" == "$backup" ]]
rm -f "$owner"
printf '%s\n' VPSMANAGER_WIREGUARD_PAIR_ROLLED_BACK
