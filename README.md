# BFT Exit

![BFT Exit](docs/bft.svg)

BFT Exit is the Linux endpoint manager for Better Fingerprint Transmission. It configures the final node of a controlled network experiment. Compare captures from controlled observation points against a direct baseline to evaluate how network characteristics change along a route.

## Features

- Manage multiple VLESS over TLS listeners independently. Each listener can be viewed, edited, enabled, disabled, or removed. New listeners get a generated UUID and can use a shared certificate or a dedicated certificate.
- Manage and independently enable or disable WireGuard peers with public-key authentication, relay source IPv4 filtering, and per-peer device source addresses. Peers share one UDP listener.
- Integrate with the host's nftables rules to allow traffic from designated relay addresses and automatically restore managed WireGuard forwarding and NAT rules.
- Access the management panel on a loopback address. When configured, the signed-in header shows a masked public IPv4 address that can be copied in full.

## Installation

Use a dedicated Ubuntu test host. Build with Go 1.23 or later. The host needs systemd, WireGuard kernel support, `wireguard-tools`, `iproute2`, and `nftables`. Ordinary listeners also require an existing Xray executable on the system PATH.

Build from the repository root for the host's CPU architecture. If building on a different architecture, set `GOARCH` for the target. Copy the executable and both unit files to the test host.

```sh
CGO_ENABLED=0 GOOS=linux go build -trimpath -o bft-exit .
```

On the test host:

```sh
sudo apt-get install -y wireguard-tools iproute2 nftables
sudo install -m 0755 bft-exit /usr/local/bin/bft-exit
sudo ln -s /usr/local/bin/bft-exit /usr/local/bin/bftexit
sudo install -m 0644 deploy/bft-exit.service /etc/systemd/system/bft-exit.service
sudo install -m 0644 deploy/bft-exit-vless.service /etc/systemd/system/bft-exit-vless.service
sudo /usr/local/bin/bft-exit init
sudo systemctl daemon-reload
sudo systemctl enable --now bft-exit
```

Read the management key on the test host with `sudo cat /var/lib/bft-exit/admin.key`. On your workstation, run `ssh -N -L 127.0.0.1:8000:127.0.0.1:8000 <ssh-host>`, then open `http://127.0.0.1:8000` and sign in. You can also publish the loopback service through a Cloudflare Tunnel protected by Cloudflare Access. Preserve the original HTTP Host header.

Complete [host firewall integration](#host-firewall-integration) before enabling listeners. Configure any provider firewall separately for the protocols and ports in use.

## Setup

The menu names below are English translations of the current interface.

**Ordinary inbound.** Upload a shared PEM certificate chain and private key in **Certificate Management**, or upload a dedicated pair when adding a listener. Enter a name, listening IPv4 address, TCP port, and relay source IPv4 address. Select the certificate and save. Configure the relay with the matching endpoint, UUID, and TLS server name, and trust the issuing CA. Use VLESS TCP (RAW) with TLS and leave Flow empty.

**WireGuard inbound.** Enable and persist `net.ipv4.ip_forward=1` on the host. Set the uplink and UDP listener in the panel. Add a peer with the relay source IPv4, device public key, and any device source IPv4 `/32` addresses. The panel assigns a tunnel address and starts WireGuard once the uplink and at least one peer are configured. Add the exit public key to the local endpoint and point the relay's UDP target to the same exit port. Check the handshake and open a new connection from the test device.

To show the exit's public IPv4 in the header, set `BFT_EXIT_PUBLIC_IPV4` in `/etc/default/bft-exit` and restart the panel. On a host behind provider NAT, use the public address assigned by the provider.

## Host firewall integration

The current installation requires a one-time nftables setup. In the existing `table inet filter`, add two regular chains:

```nft
chain bft_exit_input {
    comment "BFT Exit integration";
}
chain bft_exit_forward {
    comment "BFT Exit integration";
}
```

Add `jump bft_exit_input` and `jump bft_exit_forward` in the corresponding `input` and `forward` base chains. In the input chain, put the jump after loopback allowances and rules that drop invalid connections, and before broad port allowances. Keep the host's SSH access and other service policies. Validate the persistent rules with `sudo nft -c -f /etc/nftables.conf` before reloading. Verify reachability from the relay after the reload.

BFT Exit manages the contents of the two dedicated chains and the `inet bft_exit` table. Editing the WireGuard listener or a peer can briefly interrupt active connections. Keep backups of `/var/lib/bft-exit` private because they contain management credentials and private keys.

## Uninstall

Run `sudo bftexit uninstall` and type `UNINSTALL` to remove the services, program, and managed network rules while keeping settings and keys. For a clean installation test, use `sudo bftexit uninstall --purge` instead and type `PURGE` to delete settings, keys, and certificates as well. Back up any data you want to reuse before purging.

The command leaves nftables and shared dependencies installed. It empties the two BFT Exit integration chains and keeps their definitions and jumps available for reinstall.

## Roadmap

- Use English as the primary interface language and offer Simplified Chinese as a secondary language.
- Consider HY2 over QUIC/UDP for the relay-to-exit leg of ordinary routes once the current routes pass end-to-end acceptance. Use a private CA and a separate random credential per relay.
- Discuss optional dedicated WireGuard UDP ports per peer, including interfaces, relay targets, return routes, and NAT.
- For future fresh installs, standardize on nftables. The README and installer should prominently warn that the existing firewall policy will be replaced, with a red warning in the installer. Detect the active SSH port when possible and require manual input if unclear. Stop installation if the port cannot be confirmed. Validate the new rules before applying them, preserve SSH access, and leave nftables running and enabled at boot.

## Intended use

BFT Exit is for learning and authorized network experiments only. Follow applicable local laws and use it only on devices and networks you own or have permission to test.
