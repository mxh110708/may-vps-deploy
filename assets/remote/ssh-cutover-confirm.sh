#!/usr/bin/env bash
set -euo pipefail

touch /run/may-vps-manager-ssh-cutover-ok
systemctl stop may-vps-manager-ssh-rollback.timer may-vps-manager-ssh-rollback.service 2>/dev/null || true
systemctl reset-failed may-vps-manager-ssh-rollback.service 2>/dev/null || true
rm -f /usr/local/sbin/may-vps-manager-ssh-rollback
printf 'VPSMANAGER_CUTOVER_CONFIRMED\n'
