# midea-sst-emulator

Local emulator for the Midea SST cloud phone-home protocol. Keeps Midea AC units connected when their cloud is unreachable — no internet required.

| Cloud endpoint | Seen on |
|----------------|---------|
| `module.appsmb.com:443` | USB dongles (SK105 / RTL8720CF) |
| `module-eu.msmartlife.net:28443` | Units with an integrated Wi-Fi board |

## How it works

Midea AC units phone home to their cloud endpoint using a raw SST protocol (not TLS). The handshake:

1. Device sends a **type-0 hello** (424 bytes) containing its RSA public key
2. Cloud responds with a **type-1 response** (168 bytes): RSA-encrypted `[key1 | session_key]`
3. Device decrypts, verifies `key1` against its stored secret, and confirms with a **type-2** frame
4. Both sides exchange encrypted **type-3** frames: a short burst at first, then a check-in about every 40 s

**The key discovery:** the type-1 response is **nonce-independent** — it does not incorporate the hello's random component. A captured response can be replayed for every later hello from that device. No `key1` extraction needed. No license AES reversal. No UART. No flash dump.

**The order matters:** a login alone is not enough. Devices reject a repeated type-3 frame with a type-15 error, and drop off the network a few minutes later. So the emulator captures the cloud's side of a whole session and replays it in order, each frame at the same point of the conversation. When the captured session runs out it closes the connection, and the device logs in again.

## Architecture

```
┌─────────┐  DNS: module.appsmb.com → <SERVER_IP>    ┌──────────────┐
│  Midea   │ ────────────────────────────────────────▶ │  your server │
│  AC      │  TCP :443 (SST hello)                    │  :443         │
│  dongle  │ ◀──────────────────────────────────────── │  emulator     │
└─────────┘  cloud session (replayed in order)        └──────────────┘
                                                         │
                                                         │ first connection per device:
                                                         │ passthrough to real cloud
                                                         ▼
                                                   ┌──────────┐
                                                   │ Midea    │
                                                   │ Cloud    │
                                                   └──────────┘
```

## Files

| File | Purpose |
|------|---------|
| `sst_emulator.py` | Hybrid capture/replay emulator (the main service) |
| `relay_capture.py` | Passthrough relay with full frame capture (research tool) |
| `midea-sst-emulator.service` | Systemd unit file |
| `captures/` | Per-device captured cloud sessions |
| `research_notes.md` | Full reverse-engineering findings |

## Deployment

### 1. Install on your server

**Gentoo (ebuild provided):**

```bash
emerge app-misc/midea-sst-emulator
systemctl enable --now midea-sst-emulator
```

The ebuild is in the [ha-bleeding-edge](https://github.com/tabascoz/ha-bleeding-edge) overlay under `app-misc/midea-sst-emulator`. It installs the emulator to `/usr/share/midea-sst-emulator/`, creates the state directory at `/var/lib/midea-sst-emulator/captures/`, and (with `USE=systemd`) installs and enables the systemd service.

**Manual install:**

```bash
sudo mkdir -p /var/lib/midea-sst-emulator/captures
sudo cp sst_emulator.py /var/lib/midea-sst-emulator/
sudo cp midea-sst-emulator.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now midea-sst-emulator
```

### 2. DNS override — redirect `module.appsmb.com` to your server

The Midea dongles resolve `module.appsmb.com` via DNS and connect to whatever IP it returns on port 443. To make them reach the emulator instead of the real cloud, you need to **override that DNS resolution** so the hostname points at your server's LAN IP.

**How this is typically done:** most routers (OpenWrt, pfSense, OPNsense, UniFi, Mikrotik, etc.) support a local DNS override or "DNS entry" / "address" feature in their DHCP/DNS configuration. You add a single entry mapping `module.appsmb.com` to your server's IP. The router's built-in DNS resolver (usually dnsmasq) then returns your server IP instead of the real cloud IP for any device asking.

**OpenWrt example (dnsmasq):**

```bash
uci add_list dhcp.@dnsmasq[0].address='/module.appsmb.com/<SERVER_IP>'
uci commit dhcp
/etc/init.d/dnsmasq restart
```

Replace `<SERVER_IP>` with the LAN IP of the machine running the emulator (e.g. `192.168.1.50`).

**LuCI (web UI) equivalent:** Network → DHCP and DNS → scroll to "Addresses" (or "Custom domains") → add:
```
/module.appsmb.com/<SERVER_IP>
```
Save & apply.

**Other routers:** look for a "DNS override", "DNS entry", "Address", "Local DNS", or "Host overrides" section in your router's DNS/DHCP settings. The concept is the same — a single A-record mapping `module.appsmb.com` to your server IP.

> **Note:** after changing DNS, devices may hold a cached resolution for up to their DNS TTL (typically minutes to an hour). Power-cycling the AC dongle forces an immediate re-resolution.

**If a device ignores the DNS override** (some keep connecting to an IP they already know), redirect its cloud port to the emulator with a port forward (DNAT) on the router instead. When the device and the emulator are on the same subnet, the router must also rewrite the source address (SNAT, often called NAT reflection or hairpin NAT) so that replies go back through it. All devices then appear to come from the router's IP, so run one instance per device, each on its own port and with its own `MIDEA_DEVICE_ID`.

### 3. Firewall (optional — block ACs from internet)

Once the emulator is serving all devices, you can optionally block the AC dongles from reaching the WAN entirely. This ensures they never fall back to the real cloud and confirms the emulator is doing its job.

Add a firewall rule to DROP lan→wan traffic from your AC dongle IPs:

```bash
# Example: block specific AC IPs from reaching the WAN
uci add firewall rule
uci set firewall.@rule[-1].name='Drop Midea-ac'
uci set firewall.@rule[-1].src='lan'
uci set firewall.@rule[-1].dest='wan'
uci set firewall.@rule[-1].target='DROP'
uci add_list firewall.@rule[-1].src_ip='<AC_IP_1>'
uci add_list firewall.@rule[-1].src_ip='<AC_IP_2>'
# ... add all your AC dongle IPs
uci commit firewall
/etc/init.d/firewall restart
```

> **Note:** the emulator server itself must NOT be in this block list — it needs WAN access for the initial capture phase (first connection per device is relayed to the real cloud).

### 4. Capture each device

The emulator captures a device automatically the first time it connects. The
capture grows for as long as that connection stays open. Leave it running for
about 10 minutes, then restart the emulator: the devices reconnect and are served
from their captures.

It is normal for a device to hang up and log in again every 10-30 minutes. If one
does so every minute, its capture probably contains answers to one-off status
messages near the start: capture it again while the device is idle.

To capture a device again, delete its `captures/<ip>/` directory and restart.

> **Note:** captures are stored per source IP, so give the devices fixed
> addresses (DHCP reservations).

### 5. Devices that use another endpoint

Run a second instance with the endpoint set through the environment. For
`module-eu.msmartlife.net:28443`:

```bash
MIDEA_RELAY_PORT=28443
MIDEA_RELAY_UPSTREAM_HOSTS=76.223.57.190,13.248.172.215
MIDEA_RELAY_UPSTREAM_PORT=28443
MIDEA_CAPTURE_DIR=/var/lib/midea-sst-emulator/captures-28443
```

Add a DNS override for `module-eu.msmartlife.net` as in step 2. Set the upstream
to IPs, not to the hostname: the DNS override would point it back at the emulator.

Other regions may use other hostnames. Check your
router's DNS log or connection list to see which name and port your device uses,
and look up the upstream IPs before adding the override.

> **Note:** a DNS override changes only the address, not the port. The emulator must
> be reachable on the port the device uses (443 or 28443). With a port forward
> (DNAT) or a container port mapping, `MIDEA_RELAY_PORT` can be any free port.

## Emulator modes

- **REPLAY** — if `captures/<ip>/cloud_session.json` exists, replay it for every connection
- **CAPTURE** — if there is no stored session, relay to the real cloud and capture its frames

After all devices have been captured once, the emulator works fully offline.

> **Upgrading:** `cloud_response.bin` and `ack_template.bin` from earlier versions
> are no longer used. Each device is captured again on its next connection, so the
> emulator server needs internet access at that point.

## Revert

```bash
# Router: remove DNS override
uci del_list dhcp.@dnsmasq[0].address='/module.appsmb.com/<SERVER_IP>'
uci commit dhcp && /etc/init.d/dnsmasq restart

# Router: disable firewall rule (if added)
uci set firewall.@rule[-1].enabled=0
uci commit firewall && /etc/init.d/firewall restart

# Host: stop emulator
systemctl disable --now midea-sst-emulator
```

## Requirements

- Python 3.10+ (stdlib only — no pip dependencies)
- Root/sudo for binding port 443 (or `CAP_NET_BIND_SERVICE`)
- A router with DNS override capability (OpenWrt, pfSense, UniFi, etc.)

## Credits

- Protocol reverse-engineering: [mill1000/midea-msmart](https://github.com/mill1000/midea-msmart) issue #277 + firmware RE
- Stock firmware dump: [sammothxc/midea-sk105-esphome](https://github.com/sammothxc/midea-sk105-esphome)
- LAN protocol library: [msmart-ng](https://github.com/mill1000/midea-msmart) (Python)

## Disclaimer

This software is an independent, community-driven interoperability tool.
It was developed through reverse engineering of publicly available firmware
dumps and observation of network traffic generated by hardware purchased
and owned by the author. It does not incorporate, distribute, or link
against any Midea proprietary code, binaries, or libraries.

The software communicates with Midea air-conditioning dongles using the
same SST protocol that the devices already speak natively. It does not
modify the dongle firmware, does not bypass any hardware protection
mechanism, and does not redistribute any captured data beyond the user's
own local network.

Each `cloud_session.json` capture is obtained by relaying a single
phone-home session from the user's own device to Midea's cloud service
and recording the responses — the same exchange that occurs on every
dongle boot under normal operation.

**This disclaimer is provided for informational purposes.** It does not
constitute legal advice, nor does it guarantee immunity from any claim
by Midea Corporation or any other entity. The author makes no warranty
regarding the legality of use in any particular jurisdiction. Users are
responsible for ensuring compliance with applicable local laws.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT, OR OTHERWISE,
ARISING FROM, OUT OF, OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.

## License

MIT