# BFT Exit

BFT Exit is a Linux exit-node panel for Better Fingerprint Transmission, a testbed for studying how observable network characteristics change as data traverses multiple servers. It manages a WireGuard experiment interface, registered peers, return routes, and IPv4 forwarding on the exit host. Compare captures from controlled observation points against a direct baseline to evaluate an experiment.

## Install on a dedicated Ubuntu host

Build with Go 1.23 or later. The host needs WireGuard kernel support, `wireguard-tools`, `iproute2`, `nftables`, and systemd. Copy the binary and the unit to the test host before running the installation commands there.

```sh
CGO_ENABLED=0 GOOS=linux go build -trimpath -o bft-exit .
```

```sh
sudo apt-get install -y wireguard-tools iproute2 nftables
sudo install -m 0755 bft-exit /usr/local/bin/bft-exit
sudo install -m 0644 deploy/bft-exit.service /etc/systemd/system/bft-exit.service
sudo /usr/local/bin/bft-exit init
sudo systemctl daemon-reload
sudo systemctl enable --now bft-exit
```

The interface starts disabled on a fresh install. The panel listens on `127.0.0.1:8000`. Read the generated management key locally with `sudo cat /var/lib/bft-exit/admin.key`. For initial access over SSH, run `ssh -N -L 127.0.0.1:8000:127.0.0.1:8000 <ssh-host>`, then open `http://127.0.0.1:8000`.

For public management, configure a Cloudflare Tunnel published route with service URL `http://127.0.0.1:8000` and its default Host header. Protect the hostname with Cloudflare Access. Cloudflare handles browser HTTPS. The panel uses a local HTTP listener and has no certificate issuance or renewal workflow. The WireGuard UDP listener is handled separately by Linux. [Cloudflare Tunnel setup](https://developers.cloudflare.com/tunnel/get-started/) · [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)

## Run an experiment

1. On the dedicated host, persist IPv4 forwarding with `printf 'net.ipv4.ip_forward=1\n' | sudo tee /etc/sysctl.d/90-bft-exit.conf`, then run `sudo sysctl -p /etc/sysctl.d/90-bft-exit.conf`.
2. In the panel, enter the uplink interface, the relay's actual IPv4 source, the UDP port, and the exit's private tunnel address. Scope any hosting-provider firewall allowance for this port to the same relay IPv4.
3. Register the device's public key, a tunnel IPv4 address in the exit subnet, and the additional private source addresses as individual `/32` entries. Keep device private keys at the devices.
4. Enable the entry. Configure the client and relay with the exit's port and public key. Check the latest handshake and send a request to a controlled observation host. Revoke the peer and verify its traffic stops.

The service owns the `bft-exit` interface and the `inet bft_exit` firewall table. A separate host firewall must permit the relevant input and forwarded traffic. A panel table marked as loaded does not establish that forwarding succeeds through other host or provider rules. Firewall reloads that flush the full ruleset remove this service's table. Reapply the entry after such a reload.

Applying an entry or peer change recreates the owned interface. This can briefly interrupt existing connections and resets the displayed session counters. The last successfully applied configuration is stored under `/var/lib/bft-exit` and reapplied at startup. Back up that directory privately, including both keys. To disable the service and remove its live interface and rules, use `sudo systemctl disable --now bft-exit`.
