#!/bin/sh
set -eu

domain="${1:-}"
vps_host="${2:-}"
vps_user="${3:-}"
vps_key="${4:-}"
case "$domain" in
    ''|*[!A-Za-z0-9.-]*|.|..)
        echo "Usage: $0 <domain> <vps-host> <vps-user> <vps-key>" >&2
        exit 2
        ;;
esac

if [ -z "$vps_host" ] || [ -z "$vps_user" ] || [ -z "$vps_key" ]; then
    echo "Usage: $0 <domain> <vps-host> <vps-user> <vps-key>" >&2
    exit 2
fi

repo_root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cert_store="/var/lib/bf-network-installer/certs/$domain"
cert_repo="$repo_root/npm/letsencrypt/live/$domain"
vps_target="$vps_user@$vps_host"
vps_known_hosts="$(dirname -- "$vps_key")/known_hosts"

vps_ssh() {
    ssh -i "$vps_key" \
        -o BatchMode=yes \
        -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$vps_known_hosts" \
        "$vps_target" "$@"
}

test -s "$cert_store/fullchain.pem"
test -s "$cert_store/privkey.pem"
mkdir -p "$cert_repo"
install -m 644 "$cert_store/fullchain.pem" "$cert_repo/fullchain.pem"
install -m 600 "$cert_store/privkey.pem" "$cert_repo/privkey.pem"

cd "$repo_root"
if ! docker compose ps --status running --services 2>/dev/null | grep -qx 'npm'; then
    echo "acme-renew-deploy: npm container not running yet (initial install) — skipping live NPM/VPS reload" >&2
    exit 0
fi

test -r "$vps_key"
docker compose run --no-deps --rm npm-setup python /setup.py --refresh-certificate-only
docker compose restart npm

vps_ssh "sudo -n mkdir -p /etc/letsencrypt/live/$domain"
vps_ssh "sudo -n install -m 644 /dev/stdin /etc/letsencrypt/live/$domain/fullchain.pem" < "$cert_store/fullchain.pem"
vps_ssh "sudo -n install -m 600 /dev/stdin /etc/letsencrypt/live/$domain/privkey.pem" < "$cert_store/privkey.pem"
vps_ssh "sudo -n nginx -t && sudo -n systemctl reload nginx"
