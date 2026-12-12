#!/bin/sh
# Embedded in bftexit. Only replace the panel and its systemd units.
set -eu
repo=https://github.com/GlareGlimmering/bft-exit.git
bin=/usr/local/bin/bft-exit
units=/etc/systemd/system
go=/usr/lib/go-1.24/bin/go
[ -x "$go" ] || go=$(command -v go) || { echo "Install Go first." >&2; exit 1; }
test -f "$bin"
test -f "$units/bft-exit.service"
test -f /var/lib/bft-exit/config.json
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export GIT_TERMINAL_PROMPT=0
git ls-remote --tags --refs "$repo" > "$work/tags"
tag=$(awk '$2 ~ /^refs\/tags\/v[0-9]+\.[0-9]+\.[0-9]+$/ {sub(/^refs\/tags\//,"",$2); print $2}' "$work/tags" | sort -V | tail -1)
[ -n "$tag" ] || { echo "No stable release found." >&2; exit 1; }
git clone -q --depth 1 --branch "$tag" "$repo" "$work/src"
cd "$work/src"
ref="refs/tags/$tag"
[ "$(git rev-parse HEAD)" = "$(git rev-parse "$ref^{commit}")" ]
[ "$(git rev-parse "$ref")" = "$(awk -v ref="$ref" '$2==ref { print $1 }' "$work/tags")" ]
if [ ! -f deploy/update.sh ]; then
    echo "$tag predates this CLI. Keeping the installed build."
    exit 0
fi
CGO_ENABLED=0 "$go" build -trimpath -o "$work/panel" .
"$work/panel" --help > "$work/help" 2>&1
grep -q 'bftexit update' "$work/help"
if cmp -s "$work/panel" "$bin"; then
    echo "Already running the $tag build."
    exit 0
fi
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
    replace "$work/old"
    for file in $files; do
        if [ -e "$work/$file" ]; then cp -a "$work/$file" "$units/$file"; else rm -f "$units/$file"; fi
    done
    systemctl daemon-reload
    if [ "$active" = active ]; then systemctl restart bft-exit.service; fi
    rm -rf -- "$work"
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
