#!/bin/sh
set -eu

if [ -n "${BFT_EXIT_SSH_PORT:-}" ]; then
    port=$BFT_EXIT_SSH_PORT
else
    set -- ${SSH_CONNECTION:-}
    port=${4:-}
fi
if [ -z "$port" ]; then
    detected=$(ss -H -ltnp | awk '/"sshd"/ { sub(/^.*:/, "", $4); print $4 }' | sort -u)
    case "$detected" in *[!0-9]*) ;; *) port=$detected ;; esac
fi
if [ -z "$port" ] && [ -t 0 ]; then
    printf 'SSH listening port: '
    read -r port
fi
case "$port" in ''|0*|*[!0-9]*) echo 'Set BFT_EXIT_SSH_PORT to the active SSH listening port.' >&2; exit 1;; esac
[ "${#port}" -le 5 ] && [ "$port" -le 65535 ] &&
    ss -H -ltn "sport = :$port" | grep -q . || {
        echo 'The specified SSH port has no TCP listener.' >&2
        exit 1
    }
printf '\033[1;31mThis replaces the current host firewall rules and stops and disables UFW if present. Only SSH TCP %s, loopback, established traffic, and essential network traffic are allowed initially.\033[0m\n' "$port" >&2
if [ "${BFT_EXIT_FIREWALL_CONFIRM:-}" != REPLACE ]; then
    printf 'Type REPLACE to continue: '
    read -r confirm
    [ "$confirm" = REPLACE ] || exit 1
fi

for service in firewalld netfilter-persistent; do
    if systemctl is-active --quiet "$service.service" || systemctl is-enabled --quiet "$service.service"; then
        echo "Stop and disable $service before replacing its firewall rules." >&2
        exit 1
    fi
done
for family in iptables-legacy-save ip6tables-legacy-save; do
    if command -v "$family" >/dev/null 2>&1 && "$family" | grep -Eq '^-A |^:[^ ]+ (DROP|REJECT) '; then
        echo "Remove active legacy rules reported by $family before installing." >&2
        exit 1
    fi
done

umask 077
backup=$(mktemp -d /var/backups/bft-exit-nftables.XXXXXX)
nft list ruleset > "$backup/original.nft"
ufw_active=no
ufw_boot=no
ufw_config=no
nft_boot=no
systemctl is-active --quiet ufw.service && ufw_active=yes
systemctl is-enabled --quiet ufw.service && ufw_boot=yes
systemctl is-enabled --quiet nftables.service && nft_boot=yes
if [ -f /etc/ufw/ufw.conf ]; then
    cp -p /etc/ufw/ufw.conf "$backup/ufw.conf"
    if grep -Eq '^ENABLED=yes([[:space:]]|$)' "$backup/ufw.conf" ||
       grep -Eq '^[[:space:]]*chain ufw6?-' "$backup/original.nft"; then
        command -v ufw >/dev/null || { echo 'UFW is configured but its CLI is missing.' >&2; exit 1; }
        ufw_config=yes
    fi
fi
printf 'ufw_active=%s\nufw_boot=%s\nnft_boot=%s\n' "$ufw_active" "$ufw_boot" "$nft_boot" > "$backup/services"
if [ -e /etc/nftables.conf ]; then
    cp -p /etc/nftables.conf "$backup/nftables.conf"
fi
cat > "$backup/new.nft" <<NFT
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
    chain bft_exit_input {
        comment "BFT Exit integration";
    }
    chain bft_exit_forward {
        comment "BFT Exit integration";
    }
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state invalid drop
        jump bft_exit_input
        ct state established,related accept
        tcp dport $port accept
        ip protocol icmp accept
        meta l4proto ipv6-icmp accept
        udp sport 67 udp dport 68 accept
        udp sport 547 udp dport 546 accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        jump bft_exit_forward
    }
}
NFT
nft -c -f "$backup/new.nft"
# Keep the same SSH policy in force while UFW unloads its own chains.
guard="bft_exit_switch_$$"
sed -e '/^flush ruleset$/d' -e "s/^table inet filter /table inet $guard /" "$backup/new.nft" > "$backup/guard.nft"
nft -c -f "$backup/guard.nft"

# iptables-nft can produce xt expressions that nft lists but cannot reload.
# Save UFW-owned filter tables using their native compatibility frontend.
printf 'flush ruleset\n' > "$backup/ruleset.nft"
compat=""
for family in ip ip6; do
    if [ "$ufw_config" = yes ] && grep -Fxq "table $family filter {" "$backup/original.nft"; then
        nft list table "$family" filter > "$backup/$family.filter"
        if grep -Eq '^[[:space:]]*chain ufw6?-' "$backup/$family.filter"; then
            "${family}tables-nft-save" -t filter > "$backup/$family.restore"
            grep -Eq '^:ufw6?-' "$backup/$family.restore"
            "${family}tables-nft-restore" --test < "$backup/$family.restore"
            compat="$compat $family"
        fi
    fi
done
awk -v compat="$compat " '
    /^table / { skip = ($3 == "filter" && index(compat, " " $2 " ")) }
    !skip {print}
' "$backup/original.nft" >> "$backup/ruleset.nft"
nft -c -f "$backup/ruleset.nft"
echo "Previous firewall configuration saved to $backup"

restore() {
    trap - EXIT INT TERM HUP
    set +e
    echo "Firewall handoff failed. Restoring from $backup." >&2
    failed=0
    if [ -f "$backup/nftables.conf" ]; then
        cp -p "$backup/nftables.conf" /etc/nftables.conf || failed=1
    else
        rm -f /etc/nftables.conf || failed=1
    fi
    if [ "$nft_boot" = no ]; then
        systemctl disable nftables.service || failed=1
    fi
    if [ "$ufw_config" = yes ]; then
        cp -p "$backup/ufw.conf" /etc/ufw/ufw.conf || failed=1
    fi
    if [ "$ufw_boot" = yes ]; then systemctl enable ufw.service || failed=1; fi
    if [ "$ufw_active" = yes ]; then systemctl start ufw.service || failed=1; fi
    # Keep the guard through both IPv4 and IPv6 restores.
    cat "$backup/ruleset.nft" "$backup/guard.nft" | nft -f - || failed=1
    for family in ip ip6; do
        if [ -f "$backup/$family.restore" ]; then
            "${family}tables-nft-restore" < "$backup/$family.restore" || failed=1
        fi
    done
    if [ "$failed" = 0 ]; then
        nft delete table inet "$guard" || failed=1
    fi
    if [ "$failed" != 0 ]; then echo "Incomplete rollback. Check the host console and $backup." >&2; fi
    exit 1
}

nft -f "$backup/guard.nft"
trap restore EXIT
trap 'exit 1' INT TERM HUP
if [ "$ufw_config" = yes ]; then ufw --force disable; fi
if [ "$ufw_active" = yes ]; then systemctl stop ufw.service; fi
if [ "$ufw_boot" = yes ]; then systemctl disable ufw.service; fi
install -m 0644 "$backup/new.nft" /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable --now nftables.service
trap - EXIT INT TERM HUP
echo "nftables is active. SSH TCP $port is allowed."
