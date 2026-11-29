# BFT Exit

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

2. In **普通线路 · VLESS + TLS**, choose a free TCP port (default `8443`) and enter one unique random UUID per relay. Use `xray uuid` to generate a credential. Enable and apply the entry. Allow the TCP port from the relay at the host and provider firewalls.
3. On the relay, configure the exit address and port, the matching UUID and TLS server name, and keep certificate verification enabled. Choose TCP (RAW) with TLS and leave the VLESS flow empty.

The panel starts its own `bft-exit-vless.service` from the preinstalled binary. To rotate a certificate, replace the two PEM files and apply the ordinary listener again. To revoke a relay, remove its UUID and apply. Applying changes restarts the ordinary listener. Inspect its state with `systemctl status bft-exit-vless.service`. Use the panel to disable the entry before removing its service unit.

## Run an experiment

1. On the dedicated host, persist IPv4 forwarding with `printf 'net.ipv4.ip_forward=1\n' | sudo tee /etc/sysctl.d/90-bft-exit.conf`, then run `sudo sysctl -p /etc/sysctl.d/90-bft-exit.conf`.
2. In the panel, enter the uplink interface, the relay's actual IPv4 source, the UDP port, and the exit's private tunnel address. Scope any hosting-provider firewall allowance for this port to the same relay IPv4.
3. Register the device's public key, a tunnel IPv4 address in the exit subnet, and the additional private source addresses as individual `/32` entries. Keep device private keys at the devices.
4. Enable the entry. Configure the client and relay with the exit's port and public key. Check the latest handshake and send a request to a controlled observation host. Revoke the peer and verify its traffic stops.

The service owns the `bft-exit` interface and the `inet bft_exit` firewall table. A separate host firewall must permit the relevant input and forwarded traffic. A panel table marked as loaded does not establish that forwarding succeeds through other host or provider rules. Firewall reloads that flush the full ruleset remove this service's table. Reapply the entry after such a reload.

Applying a WireGuard entry or peer change recreates the owned interface. This can briefly interrupt existing connections and resets the displayed session counters. The saved settings in `/var/lib/bft-exit` are reapplied at startup. Back up that directory privately. It contains management and data-plane credentials. To stop both listeners and remove the live WireGuard interface and rules, use `sudo systemctl disable --now bft-exit`.
