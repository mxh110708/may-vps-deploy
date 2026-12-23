#!/usr/bin/env bash
set -euo pipefail

: "${VPS_PARAM_SSH_PRIMARY:?}"
: "${VPS_PARAM_SSH_RESCUE:?}"

managed='/etc/ssh/sshd_config.d/00-00-local-access.conf'
stamp="$(date -u +%Y%m%d-%H%M%S)"
backup="/root/may-vps-manager-backups/${stamp}/ssh-cutover/00-00-local-access.conf"
install -d -m 0700 "$(dirname "$backup")"
cp -a "$managed" "$backup"

cat > /usr/local/sbin/may-vps-manager-ssh-rollback <<EOF
#!/usr/bin/env bash
set -eu
if [[ ! -e /run/may-vps-manager-ssh-cutover-ok ]]; then
  cp -a '$backup' '$managed'
  sshd -t
  systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service
fi
EOF
chmod 0700 /usr/local/sbin/may-vps-manager-ssh-rollback
rm -f /run/may-vps-manager-ssh-cutover-ok
systemctl stop may-vps-manager-ssh-rollback.timer may-vps-manager-ssh-rollback.service 2>/dev/null || true
systemd-run --unit=may-vps-manager-ssh-rollback --on-active=5m /usr/local/sbin/may-vps-manager-ssh-rollback >/dev/null

cat > "$managed" <<EOF
Port ${VPS_PARAM_SSH_PRIMARY}
Port ${VPS_PARAM_SSH_RESCUE}

PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
chmod 0644 "$managed"
sshd -t
systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service
sleep 1
effective="$(sshd -T)"
ports="$(awk '$1=="port" {print $2}' <<<"$effective" | sort -n | uniq | paste -sd, -)"
expected="$(printf '%s\n%s\n' "$VPS_PARAM_SSH_PRIMARY" "$VPS_PARAM_SSH_RESCUE" | sort -n | paste -sd, -)"
[[ "$ports" == "$expected" ]] || { echo "Unexpected effective SSH ports: $ports" >&2; exit 1; }
printf 'VPSMANAGER_CUTOVER_PENDING\n'
