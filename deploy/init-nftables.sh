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
printf '\033[1;31mThis replaces the current host firewall rules. Only SSH TCP %s, loopback, established traffic, and essential network traffic are allowed initially.\033[0m\n' "$port" >&2
if [ "${BFT_EXIT_FIREWALL_CONFIRM:-}" != REPLACE ]; then
    printf 'Type REPLACE to continue: '
    read -r confirm
    [ "$confirm" = REPLACE ] || exit 1
fi

for service in ufw firewalld netfilter-persistent; do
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
{ printf 'flush ruleset\n'; nft list ruleset; } > "$backup/ruleset.nft"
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
restore() {
    if [ -f "$backup/nftables.conf" ]; then
        cp -p "$backup/nftables.conf" /etc/nftables.conf
    else
        rm -f /etc/nftables.conf
    fi
    nft -f "$backup/ruleset.nft"
}
if ! install -m 0644 "$backup/new.nft" /etc/nftables.conf ||
   ! systemctl enable --now nftables ||
   ! nft -f /etc/nftables.conf; then
    restore
    exit 1
fi
echo "Previous firewall configuration saved to $backup"
