# BFT Exit

![BFT Exit](docs/bft.svg)

BFT Exit is the Linux endpoint manager for Better Fingerprint Transmission. It configures the final node of a controlled network experiment. Compare captures from controlled observation points against a direct baseline to evaluate how network characteristics change along a route.

BFT Local selects the devices under test. The BFT relay carries their traffic to the selected endpoint. BFT Exit manages the receiving listeners and the final egress for the experiment.

## Features

- Manage multiple VLESS over TLS listeners independently. Each listener can be viewed, edited, enabled, disabled, or removed. New listeners get a generated UUID and can use a shared certificate or a dedicated certificate.
- Manage a separate HY2/QUIC listener with TLS, per-relay credentials, and an IPv4 source allowlist.
- Manage and independently enable or disable WireGuard peers with public-key authentication, relay source IPv4 filtering, and per-peer device source addresses. Peers share one UDP listener.
- Integrate with the host's nftables rules to allow traffic from designated relay addresses and automatically restore managed WireGuard forwarding and NAT rules.
- Access the management panel on a loopback address. When configured, the signed-in header shows a masked public IPv4 address that can be copied in full.

## Installation

On a dedicated Ubuntu 24.04 test host, run the installer from the v1.0.1-rc.4 checkout. It installs Go 1.24 and the host tools, builds for the host architecture, and initializes and starts the panel. VLESS listeners require Xray on the system PATH.

```sh
sudo apt-get update &&
sudo apt-get install -y git &&
git clone -b v1.0.1-rc.4 https://github.com/GlareGlimmering/bft-exit.git &&
sudo sh bft-exit/install.sh
```

If you already have a checkout, fetch and switch to the v1.0.1-rc.4 tag before running `install.sh`. Pass `--with-hy2` to install the SHA-256-verified Core v1.3.0 dependency on Linux AMD64 or ARM64. The ARM64 asset is built from the [same pinned Core source](https://github.com/GlareGlimmering/better-fingerprint-transmission/tree/c14928857925dc4ea3fa98de19cfa3bd2c5e7e94/kernel).

Read the management key on the test host with `sudo cat /var/lib/bft-exit/admin.key`. On your workstation, run `ssh -N -L 127.0.0.1:8000:127.0.0.1:8000 <ssh-host>`, then open `http://127.0.0.1:8000` and sign in. You can also publish the loopback service through a Cloudflare Tunnel protected by Cloudflare Access. Preserve the original HTTP Host header.

On a new host, the installer can create the host firewall integration described below. Configure any provider firewall separately for the protocols and ports in use.

## Setup

The panel defaults to English. Open the 文 menu in the header to switch to Simplified Chinese.

**Ordinary inbound.** Upload a shared PEM certificate chain and private key in **Certificate Management**, or upload a dedicated pair when adding a listener. Enter a name, listening IPv4 address, TCP port, and relay source IPv4 address. Select the certificate and save. Configure the relay with the matching endpoint, UUID, and TLS server name, and trust the issuing CA. Use VLESS TCP (RAW) with TLS and leave Flow empty.

### HY2 relay pilot

1. Run `sudo sh bft-exit/install.sh --with-hy2`. On the **Ordinary listener** page, select **Add HY2**. Choose an unused UDP port distinct from WireGuard and enter the IPv4 bound on this host. If the provider maps a public IP to a private address, use the local address or `0.0.0.0` to listen and give the relay the public address.
2. Enter the relay source IPv4 addresses. Select **Generate relay credentials** to add a random identity and a 256-bit key using the browser's secure random generator. Copy the selected `username:key` line before saving, then enter the two parts separately on Relay. Manual entry is also available. New entries append to the saved list by default. Selecting **Replace all existing credentials** makes the submitted list the entire set of accepted relay identities. A blank field keeps existing credentials.
3. Upload the private-CA-signed server certificate chain and its private key. Enter the certificate's DNS name, save, and enable the listener. The existing nftables input jump must precede broader port allowances. Check the configured UDP listener and the provider firewall. The panel's online indicator checks the local service and UDP socket.
4. Give the relay operator the exit address, UDP port, certificate DNS name, CA public PEM, and its own username and key. Keep the server private key on Exit and send the relay key privately. Configure the relay's TCP and UDP echo probes with reachable test hosts outside the private and reserved networks blocked by the listener. Confirm both probes before binding one test account. Keep the VLESS outbound available for manual rollback. See the [relay pilot instructions](https://github.com/GlareGlimmering/better-fingerprint-transmission/blob/6d51fa0b3f215014e7a2f2997d375f682f546768/docs/OPERATIONS.md#second-hop-hy2-pilot).

**WireGuard inbound.** Enable and persist `net.ipv4.ip_forward=1` on the host. Set the uplink and UDP listener in the panel. Add a peer with the relay source IPv4, device public key, and any device source IPv4 `/32` addresses. The panel assigns a tunnel address and starts WireGuard once the uplink and at least one peer are configured. Add the exit public key to the local endpoint and point the relay's UDP target to the same exit port. Check the handshake and open a new connection from the test device.

To show the exit's public IPv4 in the header, set `BFT_EXIT_PUBLIC_IPV4` in `/etc/default/bft-exit` and restart the panel. On a host behind provider NAT, use the public address assigned by the provider.

## Host firewall integration

**A fresh installation can replace the entire host firewall policy.** On a dedicated host, the installer checks the SSH port, prompts for confirmation in red, saves a backup, validates the new rules and enables nftables at boot. When SSH port detection is unavailable, enter the port or pass `sudo BFT_EXIT_SSH_PORT=2222 sh bft-exit/install.sh` using the actual port. Disable any conflicting firewall service and retire active legacy iptables rules before running the installer. Existing installations with the integration chains keep their current policy.

For manual integration on an existing installation, add these regular chains to `table inet filter`:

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

- Discuss optional dedicated WireGuard UDP ports per peer, including interfaces, relay targets, return routes, and NAT.

## Intended use

BFT Exit is for learning and authorized network experiments only. Follow applicable local laws and use it only on devices and networks you own or have permission to test.
