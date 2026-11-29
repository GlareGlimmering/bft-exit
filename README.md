# BFT Exit

![BFT Exit](docs/bft.svg)


BFT Exit is a Linux exit-node panel for Better Fingerprint Transmission, a testbed for studying how observable network characteristics change as data traverses multiple servers. It manages a VLESS over TLS data listener and a WireGuard experiment interface with registered peers, return routes, and IPv4 forwarding. Compare captures from controlled observation points against a direct baseline to evaluate an experiment.

## Install on a dedicated Ubuntu host

Build with Go 1.23 or later. The host needs WireGuard kernel support, `wireguard-tools`, `iproute2`, `nftables`, and systemd. The ordinary listener uses a preinstalled `xray` executable on the system PATH, such as `/usr/local/bin/xray` or `/usr/bin/xray`. Copy the panel binary and both units to the test host before running the installation commands there.

```sh
CGO_ENABLED=0 GOOS=linux go build -trimpath -o bft-exit .
```

```sh
sudo apt-get install -y wireguard-tools iproute2 nftables
sudo install -m 0755 bft-exit /usr/local/bin/bft-exit
sudo install -m 0644 deploy/bft-exit.service /etc/systemd/system/bft-exit.service
sudo install -m 0644 deploy/bft-exit-vless.service /etc/systemd/system/bft-exit-vless.service
sudo /usr/local/bin/bft-exit init
sudo systemctl daemon-reload
sudo systemctl enable --now bft-exit
```

Both data listeners start disabled on a fresh install. The panel listens on `127.0.0.1:8000`. Read the generated management key locally with `sudo cat /var/lib/bft-exit/admin.key`. For initial access over SSH, run `ssh -N -L 127.0.0.1:8000:127.0.0.1:8000 <ssh-host>`, then open `http://127.0.0.1:8000`.

For public management, configure a Cloudflare Tunnel published route with service URL `http://127.0.0.1:8000` and its default Host header. Protect the hostname with Cloudflare Access. Cloudflare handles browser HTTPS. [Cloudflare Tunnel setup](https://developers.cloudflare.com/tunnel/get-started/) · [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)

## Set up the ordinary listener

1. Install the PEM server certificate chain and its private key. Use a certificate whose DNS name or IP address matches the name the relay verifies. Configure the relay to trust the issuing CA or the specific self-signed certificate.

   ```sh
   sudo install -m 0600 exit-chain.pem /var/lib/bft-exit/vless.crt
   sudo install -m 0600 exit-key.pem /var/lib/bft-exit/vless.key
   ```

2. Open **普通入站** and choose **新增入站**. Enter a name, then choose the host IPv4 and a free TCP port (default `8443`). Choose the shared pair uploaded under **证书管理**, or upload a dedicated certificate and private key. Existing entries keep their certificate selection. The panel generates a read-only UUID for a new entry. Use the rotation button to replace that UUID. Select **保存** to apply the configuration. Each new ordinary entry starts on save. Each row has its own switch and opens its editor when selected. Edits preserve the listener switch setting. Allow the TCP port from the relay at the host and provider firewalls.
3. On the relay, configure the exit address and port, the matching UUID and TLS server name, and keep certificate verification enabled. Choose TCP (RAW) with TLS and leave the VLESS flow empty.

The panel starts its own `bft-exit-vless.service` from the preinstalled binary. Save a new certificate pair or rotate the UUID, then start the configuration to apply it. Delete an ordinary entry from its row to remove it. Verify TCP reachability from the relay separately.

## Run an experiment

1. On the dedicated host, persist IPv4 forwarding with `printf 'net.ipv4.ip_forward=1\n' | sudo tee /etc/sysctl.d/90-bft-exit.conf`, then run `sudo sysctl -p /etc/sysctl.d/90-bft-exit.conf`.
2. In the panel, set the uplink and UDP listener. The exit private tunnel address is retained by the panel.
3. Register the device's public key, a tunnel IPv4 address in the exit subnet, and the additional private source addresses as individual `/32` entries. Keep device private keys at the devices.
4. Save the configuration. WireGuard starts automatically when its outbound interface and at least one peer are configured. Saving edits to a running entry applies them immediately. Configure the client and relay with the exit port and public key. Check the latest handshake and send a request to a controlled observation host. If rotating the exit key, coordinate the key replacement with the client.

The service owns the `bft-exit` interface and the `inet bft_exit` firewall table. A separate host firewall must permit the relevant input and forwarded traffic. A panel table marked as loaded does not establish that forwarding succeeds through other host or provider rules. After a host firewall reload, the panel automatically restores its own table and managed chains.

Applying a WireGuard entry or peer change recreates the owned interface. This can briefly interrupt existing connections and resets the displayed session counters. Upgrades use the previously active configuration. Legacy draft.json files are retained for reference. The saved settings in `/var/lib/bft-exit` are reapplied at startup. Back up that directory privately. It contains management and data-plane credentials. To stop both listeners and remove the live WireGuard interface and rules, use `sudo systemctl disable --now bft-exit`.

## Roadmap

A future ordinary route can use Hysteria 2 over QUIC/UDP between the relay and exit, with a private CA to verify the exit certificate and a separate random credential per relay. The local-to-relay leg keeps its current Hysteria 2 configuration. Implementation is deferred until the current routes complete end-to-end acceptance.

Independent WireGuard UDP ports per peer are deferred for discussion. Existing peers use a shared interface port. Optional dedicated interfaces will need coordinated relay targets, return routes, NAT, and source-scoped UDP rules.

Fresh-install firewall initialization is deferred:

- Standardize on nftables regardless of the VPS's previous firewall setup. Warn that installation replaces the existing firewall policy. Put a prominent warning in the README and show the warning in red in the installer before making changes.
- Detect the active SSH listening port where possible. If detection fails or is ambiguous, require the operator to enter the SSH port. Installation must stop before changing the firewall if it cannot determine a valid port.
- Preserve access on the confirmed SSH port, validate the replacement ruleset before applying it, and keep nftables enabled and running.

## Public address display

Set BFT_EXIT_PUBLIC_IPV4 in /etc/default/bft-exit and restart the panel once. Use the IPv4 assigned by the provider, including when the host interface only has a private address. The management header masks the last three octets and copies the full address on click. The public address is only rendered after sign-in.

## Host firewall integration

For nftables hosts using an existing `inet filter` table with default-drop chains, add the following regular chains once, inside that table:

    chain bft_exit_input {
        comment "BFT Exit integration";
    }
    chain bft_exit_forward {
        comment "BFT Exit integration";
    }

In the existing `input` base chain add `jump bft_exit_input`. In the existing `forward` base chain add `jump bft_exit_forward`. Place each jump after any mandatory deny rules and before the final drop or reject. Keep both chains in the persistent host configuration and reserve their contents for BFT Exit. Validate the host configuration with `sudo nft -c -f /etc/nftables.conf` before reloading it. Keep SSH and general firewall rules in the host configuration.

Enter the relay source IPv4 when adding or editing each ordinary inbound. Managed IPv4 listeners accept only that source. Put the BFT input jump before any broad port allow rules. Legacy enabled listeners retain their settings until edited. WireGuard takes its UDP and forwarding allowances from the peer configuration. Remove any redundant manual allowances for those entries after confirming the managed rules work. Provider firewalls remain separate. BFT Exit checks for missing rules every five seconds and can restore its NAT table without recreating a healthy WireGuard interface or restarting Xray.
