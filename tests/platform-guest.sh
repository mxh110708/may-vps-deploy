#!/usr/bin/env bash
# Only run on the fresh disposable guest prepared by platform-vm.py.
set -Eeuo pipefail
[[ -n "$1" && "$(cat /etc/may-test-id)" == "$1" && "$(hostname)" == may-platform ]]
cd /mnt/may
trap 'echo "FAILED line=$LINENO"' ERR
umask 077
mkdir /usr/local/platform-test
cd /usr/local/platform-test
export PATH=/usr/local/platform-test:$PATH
cat > apt-get <<'APT'
#!/bin/bash
set -eu
case " $* " in
  *" update "*) exit 0 ;;
  *" install "*) exec /usr/bin/apt-get -o Dpkg::Use-Pty=0 -y --no-install-recommends install /mnt/may/*.deb ;;
  *) exit 1 ;;
esac
APT
cat > curl <<'CURL'
#!/bin/bash
set -eu
while [[ "$1" != --output ]]; do shift; done
[[ "$3" == "https://github.com/SagerNet/sing-box/releases/download/v$VPS_PARAM_VERSION/$VPS_PARAM_ASSET_NAME" ]]
cp "/mnt/may/$VPS_PARAM_ASSET_NAME" "$2"
CURL
chmod 700 apt-get curl
remote() {
    echo "STEP $1"
    bash -c 'source /mnt/may/firewall-tools.sh; export -f may_firewall; exec bash "/mnt/may/$1.sh"' _ "$1"
}
bash /mnt/may/audit.sh
ssh-keygen -t ed25519 -N '' -q -f key
export VPS_PARAM_ADMIN_USER=mayqa VPS_PARAM_BOOTSTRAP_PORT=22 VPS_PARAM_SSH_PRIMARY=23101 VPS_PARAM_SSH_RESCUE=23102
export VPS_PARAM_ADMIN_PASSWORD VPS_PARAM_PUBLIC_KEY
VPS_PARAM_ADMIN_PASSWORD=$(head -c 24 /dev/urandom | base64)
VPS_PARAM_PUBLIC_KEY=$(cat key.pub)
[[ "$(command -v apt-get)" == /usr/local/platform-test/apt-get ]]
export VPS_PARAM_TRANSACTION_ID="${1//-/}" VPS_PARAM_NETWORK_MANAGED=false
remote deployment-baseline-arm
export VPS_PARAM_DEPLOYMENT_BASELINE="/root/may-vps-manager-transaction-baselines/$VPS_PARAM_TRANSACTION_ID"
remote bootstrap-access
remote base-system
for tool in nft jq unzip dig sudo ip python3; do command -v "$tool"; done
remote ssh-transition
access() {
    for p in 23101 23102; do
        for name in root mayqa; do
            ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o UserKnownHostsFile=known -i key -p "$p" "$name@127.0.0.1" true
        done
    done
}
access
export VPS_PARAM_ROLE=ShadowsocksLanding VPS_PARAM_LANDING_PORT=24444
export VPS_PARAM_KOMARI_ENABLED=false VPS_PARAM_REALITY_ENABLED=false VPS_PARAM_ANYTLS_ENABLED=false VPS_PARAM_SHADOWSOCKS_ENABLED=true
export VPS_PARAM_VERSION VPS_PARAM_ASSET_NAME VPS_PARAM_SHA256
# shellcheck disable=SC1091
source /mnt/may/old
remote sing-box-install
export VPS_PARAM_CONFIG_JSON
secret=$(openssl rand -base64 16)
VPS_PARAM_CONFIG_JSON='{"inbounds":[{"type":"shadowsocks","listen":"0.0.0.0","listen_port":24444,"method":"2022-blake3-aes-128-gcm","password":"'"$secret"'"}],"outbounds":[{"type":"direct"}]}'
remote sing-box-apply-config
export VPS_PARAM_TCP_PORTS=22,23101,23102 VPS_PARAM_RESTRICTED_PORT=24444 VPS_PARAM_ALLOWED_IPV4S=10.0.2.2
remote nftables-apply
access
remote final-validate
remote ssh-cutover
access
[[ -z "$(ss -H -lnt 'sport = :22')" ]]
remote ssh-cutover-confirm
export VPS_PARAM_TCP_PORTS=23101,23102
remote nftables-apply
remote firewall-preflight
export VPS_PARAM_SNAPSHOT_DIR=$VPS_PARAM_DEPLOYMENT_BASELINE VPS_PARAM_KIND=deployment-committed
remote deployment-snapshot-delete
[[ ! -e "$VPS_PARAM_DEPLOYMENT_BASELINE" ]]
unset VPS_PARAM_DEPLOYMENT_BASELINE
verify() {
    sleep 2
    remote final-validate
    [[ "$(sing-box version | awk 'NR==1 {print $3}')" == "$1" ]]
    python3 /mnt/may/traffic.py
    echo "TRAFFIC_OK $1"
}
verify "$VPS_PARAM_VERSION"
sha256sum /etc/sing-box/config.json /etc/nftables.conf /etc/ssh/sshd_config.d/00-00-local-access.conf > protected
sha256sum /usr/local/bin/sing-box > original
export VPS_PARAM_SOURCE_ROLE=$VPS_PARAM_ROLE VPS_PARAM_TARGET_ROLE=$VPS_PARAM_ROLE VPS_PARAM_COMPONENTS=Protocols VPS_PARAM_TIMEOUT_MINUTES=30
remote protocol-migration-arm-rollback
export VPS_PARAM_EXPECTED_BACKUP
VPS_PARAM_EXPECTED_BACKUP=$(cat /var/lib/may-vps-manager/transaction.owner)
# shellcheck disable=SC1091
source /mnt/may/new
if VPS_PARAM_SHA256=$(printf '%064d' 0) remote proxy-core-upgrade; then exit 2; fi
sha256sum -c original
remote proxy-core-upgrade
systemctl restart sing-box
verify "$VPS_PARAM_VERSION"
sha256sum -c protected
remote maintenance-transaction-commit
export VPS_PARAM_BACKUP_PATH=$VPS_PARAM_EXPECTED_BACKUP VPS_PARAM_SCOPE=Full VPS_PARAM_DESKTOP_PROTOCOL_ONLY=true
printf '\n' >> /etc/sing-box/config.json
remote maintenance-restore-apply
sha256sum -c original
sha256sum -c protected
verify 1.14.4
access
echo PLATFORM_OK
