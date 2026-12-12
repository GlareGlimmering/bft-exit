#!/bin/sh
set -eu

[ "$(id -u)" -eq 0 ] || { echo "Run this installer with sudo." >&2; exit 1; }
with_hy2=false
case "$#:${1:-}" in
    0:) ;;
    1:--with-hy2) with_hy2=true ;;
    *) echo "Usage: sudo sh install.sh [--with-hy2]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")"
test -f go.mod
test -f deploy/bft-exit.service
test -f deploy/bft-exit-vless.service
test -f deploy/bft-exit-hy2.service
test -f deploy/bft-exit-hy2@.service

apt-get update
apt-get install -y golang-1.24-go wireguard-tools iproute2 nftables curl

work=$(mktemp -d)
trap 'rm -f -- "$work/panel" "$work/core"; rmdir "$work"' EXIT
CGO_ENABLED=0 /usr/lib/go-1.24/bin/go build -trimpath -o "$work/panel" .

if [ "$with_hy2" = true ]; then
    case "$(uname -m)" in
        x86_64)
            asset=bft-core-linux-amd64
            base=https://github.com/GlareGlimmering/better-fingerprint-transmission/releases/download/v2.0.1-rc.1
            ;;
        aarch64)
            asset=bft-core-linux-arm64
            base=https://github.com/GlareGlimmering/bft-exit/releases/download/v1.0.1-rc.2
            ;;
        *) echo "The HY2 release supports Linux AMD64 and ARM64." >&2; exit 1 ;;
    esac
    checksum=$(awk -v asset="$asset" '$2 == asset {print $1}' deploy/hy2-core.sha256)
    [ "${#checksum}" -eq 64 ]
    curl -fsSL "$base/$asset" -o "$work/core"
    printf '%s  %s\n' "$checksum" "$work/core" | sha256sum -c -
fi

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
if [ "$with_hy2" = true ]; then
    install -m 0755 "$work/core" /usr/local/bin/.bft-exit-hy2-core.new
    mv /usr/local/bin/.bft-exit-hy2-core.new /usr/local/bin/bft-exit-hy2-core
fi
install -m 0755 "$work/panel" "$target"
[ -L "$cli" ] || ln -s "$target" "$cli"
install -m 0644 deploy/bft-exit-setup.service deploy/bft-exit.service deploy/bft-exit-vless.service deploy/bft-exit-hy2.service deploy/bft-exit-hy2@.service /etc/systemd/system/
"$cli" init

systemctl daemon-reload
systemctl enable bft-exit
systemctl restart bft-exit
curl -fsS --retry 5 --retry-connrefused --max-time 3 -o /dev/null http://127.0.0.1:8000/
echo "BFT Exit is listening on http://127.0.0.1:8000."
echo "Read the admin key with sudo cat /var/lib/bft-exit/admin.key."
