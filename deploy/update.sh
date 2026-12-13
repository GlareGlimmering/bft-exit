#!/bin/sh
# Embedded in bftexit. Only replace the panel and its systemd units.
set -eu
tag=$1
bin=/usr/local/bin/bft-exit
units=/etc/systemd/system
test -f "$bin"
test -f "$units/bft-exit.service"
test -f /var/lib/bft-exit/config.json
case "$(uname -m)" in
 x86_64) arch=amd64 ;;
 aarch64) arch=arm64 ;;
 *) echo "Unsupported architecture" >&2; exit 1 ;;
esac
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
base=https://github.com/GlareGlimmering/bft-exit/releases/download/$tag
archive=bft-exit-installer-$tag.tar.gz
asset=bft-exit-linux-$arch
for item in SHA256SUMS "$archive" "$asset"; do
 curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --max-time 120 -o "$item" "$base/$item"
done
for item in "$archive" "$asset"; do
 awk -v f="$item" '$2==f || $2=="*"f { print $1 "  " f }' SHA256SUMS | sha256sum -c -
done
tar -xzf "$archive" deploy
mv "$asset" panel
chmod 755 panel
"$work/panel" --help > "$work/help" 2>&1
grep -q 'bftexit update' "$work/help"
files='bft-exit-setup.service bft-exit.service bft-exit-vless.service bft-exit-hy2.service bft-exit-hy2@.service'
for file in $files; do
    test -f "deploy/$file"
    if [ -e "$units/$file" ]; then cp -a "$units/$file" "$work/$file"; fi
done
cp -p "$bin" "$work/old"
active=$(systemctl show -p ActiveState --value bft-exit.service)
case "$active" in
    active|inactive) ;;
    *) echo "Wait for a stable service state before updating." >&2; exit 1 ;;
esac
replace() {
    staged=$(mktemp "$bin.XXXXXX")
    install -m 0755 "$1" "$staged"
    mv -fT "$staged" "$bin"
}
rollback() {
    trap - EXIT
    echo "Update failed. Restoring the previous panel and units." >&2
    echo "Recovery files: $work" >&2
    cd "$work"
    replace "$work/old"
    for file in $files; do
        if [ -e "$work/$file" ]; then cp -a "$work/$file" "$units/$file"; else rm -f "$units/$file"; fi
    done
    systemctl daemon-reload
    if [ "$active" = active ]; then systemctl restart bft-exit.service; fi
    exit 1
}
trap rollback EXIT
replace "$work/panel"
for file in $files; do install -m 0644 "deploy/$file" "$units/$file"; done
systemctl daemon-reload
if [ "$active" = active ]; then
    systemctl restart bft-exit.service
    curl --noproxy '*' -fsS --retry 5 --retry-connrefused --max-time 3 -o /dev/null http://127.0.0.1:8000/
fi
trap 'rm -rf -- "$work"' EXIT
echo "BFT Exit updated to $tag."
