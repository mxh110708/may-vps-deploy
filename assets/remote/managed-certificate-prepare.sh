#!/usr/bin/env bash
set -euo pipefail
: "${VPS_PARAM_EXPECTED_TRANSACTION:?}"
export DEBIAN_FRONTEND=noninteractive
packages=(certbot ca-certificates openssl)
check='import certbot.main'
if [[ ${VPS_PARAM_CERT_PROVIDER:-Cloudflare} != Http01 ]]; then
  packages+=(python3-certbot-dns-cloudflare)
  check+=', certbot_dns_cloudflare'
fi
if ! /usr/bin/python3 -c "$check"; then
  apt-get -o DPkg::Lock::Timeout=60 update -qq >/dev/null
  vps_transaction_check
  apt-get -o DPkg::Lock::Timeout=60 install -y -qq "${packages[@]}" >/dev/null
fi
/usr/bin/python3 -c "$check"
printf '%s\n' VPSMANAGER_CERTIFICATE_PREPARED
