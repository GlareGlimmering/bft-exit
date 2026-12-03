#!/bin/sh
set -eu

[ "$(id -u)" -eq 0 ] || { echo "Run this installer with sudo." >&2; exit 1; }
cd "$(dirname "$0")"
test -f go.mod
test -f deploy/bft-exit.service
test -f deploy/bft-exit-vless.service

apt-get update
apt-get install -y golang-1.24-go wireguard-tools iproute2 nftables curl

binary=$(mktemp)
trap 'rm -f -- "$binary"' EXIT
CGO_ENABLED=0 /usr/lib/go-1.24/bin/go build -trimpath -o "$binary" .

target=/usr/local/bin/bft-exit
cli=/usr/local/bin/bftexit
if [ -e "$cli" ] || [ -L "$cli" ]; then
    case "$(readlink "$cli" || :)" in
        "$target"|bft-exit) ;;
        *) echo "$cli is already in use." >&2; exit 1 ;;
    esac
fi
if [ ! -f /var/lib/bft-exit/config.json ] &&
   ! { nft list chain inet filter bft_exit_input >/dev/null 2>&1 &&
       nft list chain inet filter bft_exit_forward >/dev/null 2>&1; }; then
    sh deploy/init-nftables.sh
fi
install -m 0755 "$binary" "$target"
[ -L "$cli" ] || ln -s "$target" "$cli"
install -m 0644 deploy/bft-exit.service deploy/bft-exit-vless.service /etc/systemd/system/
"$cli" init

systemctl daemon-reload
systemctl enable bft-exit
systemctl restart bft-exit
curl -fsS --retry 5 --retry-connrefused --max-time 3 -o /dev/null http://127.0.0.1:8000/
echo "BFT Exit is listening on http://127.0.0.1:8000."
echo "Read the admin key with sudo cat /var/lib/bft-exit/admin.key."
