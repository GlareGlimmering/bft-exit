# BFT Exit

![BFT Exit](docs/bft.svg)

BFT Exit is the Linux endpoint manager for Better Fingerprint Transmission. It configures the final node of a controlled network experiment. Compare captures from controlled observation points against a direct baseline to evaluate how network characteristics change along a route.

BFT Local selects the devices under test. The BFT relay carries their traffic to the selected endpoint. BFT Exit manages the receiving listeners and the final egress for the experiment.

## Stable v2.1.0

**Optional download shaping.** Open **BFT → Peer**, add or edit a device address, select **Smooth downloads** beside it and save. Exit restores this setting when it recreates the tunnel. Uncheck it and save to remove that address from shaping. Saving peer edits can briefly interrupt the tunnel.

Selected IPv4 devices across all peers share one 40 Mbps downstream queue on the Exit tunnel interface (12,000-byte burst, 100 ms TBF latency setting). Other addresses use the higher-priority band without this rate cap. The feature is off by default. It can absorb short bursts but can add queueing delay or limit large transfers. It does not guarantee delivery or apply to ordinary listeners or Relay-hosted exits. Requires Linux iproute2 with tc, PRIO, TBF and u32 support.

**Forwarding setup.** If IPv4 forwarding is already live, setup offers a separate opt-in to persist it across reboots. Conflicting settings in the managed file are preserved.

Fresh installations select a random private /24 subnet and skip the legacy 10.77.0.0/24 range. Upgrades retain existing addresses. If two independent exits assign the same tunnel IPv4, edit one peer and copy its updated setup to Local.

The Relay card masks IPv4 addresses while the copy button keeps the complete target. On fresh installations, confirming firewall replacement also stops and disables UFW. Review the firewall instructions below before installation.

Pair Exit with [BFT Local](https://github.com/GlareGlimmering/bft-local). Create one peer per independent route. For two relays reaching the same Exit, enter the corresponding Local key and relay source IPv4 for each peer. Give each peer a unique tunnel address and disjoint device addresses. Devices sharing a route can share a peer.

## Features

- Manage multiple VLESS over TLS listeners independently. Each listener can be viewed, edited, enabled, disabled, or removed. New listeners get a generated UUID and can use a shared certificate or a dedicated certificate.
- Manage independent HY2/QUIC listeners with TLS, per-relay credentials, and an IPv4 source allowlist.
- Manage and independently enable or disable WireGuard peers with public-key authentication, relay source IPv4 filtering, and per-peer device source addresses. Peers share one UDP listener.
- Integrate with the host's nftables rules to allow traffic from designated relay addresses and automatically restore managed WireGuard forwarding and NAT rules.
- Access the management panel on a loopback address. When configured, the signed-in header shows a masked public IPv4 address that can be copied in full.

## Installation or upgrade

**Before installing**, back up the system and confirm console access. On a fresh host the firewall setup can replace existing rules. Review the firewall section before confirming changes. Keep your SSH port available.

If your installed CLI supports pinned binary upgrades, run `sudo bftexit update v2.1.0`. For a new installation or an older CLI, use the following procedure.

Use the prebuilt installer from the [v2.1.0 stable release](https://github.com/GlareGlimmering/bft-exit/releases/tag/v2.1.0) on a dedicated systemd-based Debian or Ubuntu host. It reuses existing settings, peers, keys, and certificates. The prebuilt installer skips the Go toolchain and only installs missing runtime tools.

```sh
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported release architecture"; exit 1 ;;
esac
work=$(mktemp -d) &&
cd "$work" &&
base=https://github.com/GlareGlimmering/bft-exit/releases/download/v2.1.0 &&
curl -fLSsO "$base/SHA256SUMS" &&
curl -fLSsO "$base/bft-exit-installer-v2.1.0.tar.gz" &&
curl -fLSsO "$base/bft-exit-linux-$arch" &&
sha256sum --ignore-missing -c SHA256SUMS &&
tar -xzf bft-exit-installer-v2.1.0.tar.gz &&
sudo sh ./install.sh --binary "./bft-exit-linux-$arch"
```

To build from source, run `sudo sh install.sh` from the tagged source checkout on Ubuntu 24.04 with Go 1.24 available in its package feeds. Add `--with-hy2` to install the SHA-256-verified Core v1.3.0 dependency on AMD64 or ARM64.

Read the management key on the test host with `sudo cat /var/lib/bft-exit/admin.key`. On your workstation, run `ssh -N -L 127.0.0.1:8000:127.0.0.1:8000 <ssh-host>`, then open `http://127.0.0.1:8000` and sign in. You can also publish the loopback service through a Cloudflare Tunnel protected by Cloudflare Access. Preserve the original HTTP Host header.

On a new host, the installer can create the host firewall integration described below. Configure any provider firewall separately for the protocols and ports in use.

## Setup

Under **Service readiness**, select **Set up services** if any component is missing. Confirm to install missing Xray and HY2 Core binaries from pinned releases and persist IPv4 forwarding. The server verifies SHA-256 before installing each binary. Existing system Xray installations take precedence over a new download. The setup task uses the WireGuard tools and nftables integration from installation. It does not create listeners or change provider port mappings.

**Ready** means the component is available. **Idle** means no listener is enabled. HY2 checks the service and UDP socket for each enabled listener. Test public reachability separately from the relay. On a NAT host, use the provider's external UDP port on the relay and the mapped internal port on Exit.

The panel defaults to English. Open the Translate menu in the header to switch to Simplified Chinese.

**Ordinary inbound.** Upload a shared PEM certificate chain and private key in **Certificate Management**, or upload a dedicated pair when adding a listener. Enter a name, listening IPv4 address, TCP port, and relay source IPv4 address. Select the certificate and save. Configure the relay with the matching endpoint, UUID, and TLS server name, and trust the issuing CA. Use VLESS TCP (RAW) with TLS and leave Flow empty.

### HY2 inbound

1. Ensure HY2 Core is ready under **Service readiness**. On the **Ordinary listener** page, select **Add listener → HY2**. Choose an unused UDP port distinct from all other HY2 listeners and WireGuard and enter the IPv4 bound on this host. If the provider maps a public IP to a private address, use the local address or `0.0.0.0` to listen and give the relay the public address.
2. Enter the relay source IPv4 addresses. Select **Generate relay credentials**, then **Add credential** to stage the identity and its masked 256-bit key. New credentials append by default. To rotate the full list, stage replacements and select **Replace saved credentials when saving**.
3. Choose a shared certificate or upload a dedicated certificate chain and private key. Enter a DNS name covered by the certificate. Saving a new listener starts it automatically. Editing a disabled listener keeps it disabled. Reopen the editor and select **Copy credential** to copy `username:key`. The existing nftables input jump must precede broader port allowances. Check the configured UDP listener and the provider firewall. The panel's online indicator checks the local service and UDP socket.
4. Give the relay operator the exit address, UDP port, certificate DNS name, CA public PEM, and its own username and key. Keep the server private key on Exit and send the relay key privately. Bind a test account on the relay and verify real TCP and UDP traffic through the new listener.

### BFT inbound

1. Open **BFT** and use **Edit listener** to set the internal UDP port.
2. Open **Add peer**. Enter the relay's source IPv4, the **Local public key** copied from BFT Local, and the device source IPv4 addresses as `/32` entries. Save to assign the peer a tunnel IPv4.
3. In **Setup parameters**, copy the relay target and configure a BFT route on the relay. On a NAT host, use the actual public UDP mapping and a DDNS hostname if the public address changes.
4. Click **Copy local setup** and paste the complete value into **BFT Local → Add rule → BFT Exit setup**. Check for a handshake and open a new TCP and UDP connection from the test device.

Click a peer row to edit its settings. Use **Rotate key** to replace the peer's stored public key after rotating the key on Local. Peer enable, disable, and delete controls are in the editor footer.

The BFT Relay card masks the last three IPv4 octets. Copy relay target copies the complete address and port. The panel detects the public IPv4 from the host route at startup without sending a request. If detection fails, it can display the configured public IPv4 mapping. To override detection, set `BFT_EXIT_PUBLIC_IPV4` in `/etc/default/bft-exit` and restart the panel. On a host behind provider NAT, use the public address assigned by the provider.

## Host firewall integration

**A fresh installation can replace the entire host firewall policy.** On a dedicated host, the installer checks the SSH port, prompts for confirmation in red, saves a backup, validates the new rules and enables nftables at boot. When SSH port detection is unavailable, enter the port or pass `sudo BFT_EXIT_SSH_PORT=2222 sh bft-exit/install.sh` using the actual port. Confirming `REPLACE` also stops UFW and disables it at boot. The installer checks the replacement rules before switching, keeps a temporary SSH allowance during the transition and attempts to restore the previous firewall if the handoff fails. It stores backups under `/var/backups/bft-exit-nftables.*`. Stop and disable firewalld or netfilter-persistent separately and retire any active legacy iptables rules before installing. Existing installations with the integration chains keep their current policy.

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

## Service management

Run `bftexit version`, `sudo bftexit status` and `sudo bftexit doctor` after upgrading.

| Command | Effect |
| --- | --- |
| `sudo bftexit start` | Start the panel and restore enabled listeners and peers from saved settings. |
| `sudo bftexit end` | Stop the panel, listeners and managed network path. The alias `stop` works too. Boot enablement stays unchanged. |
| `sudo bftexit update` | Download the precompiled release and verify both the installer and panel checksums. Replace the panel and systemd units. An active panel briefly restarts. A stopped panel stays stopped. |
| `sudo bftexit uninstall` | Type `PURGE` to permanently remove the panel, services, dedicated HY2 Core, managed network rules, settings, keys and certificates. The existing `--purge` spelling also works. |
| `sudo bftexit uninstall --keep-data` | Type `UNINSTALL` to remove the program and services while retaining settings and keys for reinstall. |

Updates leave the separate HY2 Core and Xray installations unchanged. If activation or the loopback HTTP check fails, the updater restores the previous executable and units. Back up your data before upgrading or purging.

The command leaves nftables and shared dependencies installed. It empties the two BFT Exit integration chains and keeps their definitions and jumps available for reinstall.

## Public mapping and recovery

In BFT, set **Public mapping** to the provider's public hostname or IPv4 and external UDP port. The **Edit listener** port must match the internal mapping. Saving the public mapping only updates the value for Relay. It cannot change the provider's firewall. Choose only the runtime components you plan to use.
See the optional [offline recovery helper](tools/recovery/README.md).

## Roadmap

- Discuss optional dedicated WireGuard UDP ports per peer, including interfaces, relay targets, return routes, and NAT.

## Intended use

BFT Exit is for learning and authorized network experiments only. Follow applicable local laws and use it only on devices and networks you own or have permission to test.
