# netmon - cyberpunk LAN monitor + blue/red defense console

A Windows-first local-network monitor that layers **device identity,
threat detection, and an authorized red-team lab** on top of packet capture.
It is *not* a Wireshark replacement — it is a SOC console that uses
**Wireshark's own engine** (tshark) for the capture + dissection.

## Three-Mode Demo (the narrative spine)

netmon is presented as three escalating modes, each with a clear risk level.
This honest layering is the project's core design principle: it proves a
device is *present* passively, inspects its traffic with the host NIC, and only
escalates to full-LAN visibility behind an explicit, reversible authorization
gate.

| Mode | What it shows | How it works | Risk |
|------|---------------|--------------|------|
| **Discovery** (`scan`) | Device grid: IP, MAC, vendor, OS guess, router flagged `[ROUTER]` | ARP cache + ping sweep + router DHCP pull (passive) | Zero |
| **Traffic Analysis** (`sniff`) | Live DNS / SNI / HTTP from this host | tshark non-promiscuous on Wi-Fi (preserves L4) | Zero |
| **Red-Team Lab** (`sniff --arp-spoof`) | Full LAN traffic (other phones/laptops) | Gated ARP-spoof; restores ARP on exit | Ethical, but gated |

Honest scope (same as Wireshark): on a switched Wi-Fi LAN, host-only capture
sees this machine + broadcasts — not every other device's packets. "Seeing
every device" = Discovery (who is present) + the opt-in, authorized redirect
for their traffic. The tool says so plainly.

## Start it

Two launchers, both serve the same UI:

| Use when | Command | URL | Usage numbers |
|----------|---------|-----|---------------|
| Normal use on any network (no admin) | `C:\Users\cy1in\netmon_host.bat` | <http://127.0.0.1:8080> | this PC only |
| Your own LAN, authorized, elevated | `C:\Users\cy1in\netmon_whole_lan_run.cmd` | <http://127.0.0.1:8081> | every device |

`netmon web` auto-discovers the LAN (bounded sweep, see below), starts a
continuous host-only capture, learns host names from DHCP/mDNS/NBNS, and
rescans every 60 s. No clicks needed.

> On a managed/school/office network you do not administer (e.g. a `172.16/16`
> pfSense LAN), use **host-only**. Discovery and names work there; the
> authorized whole-LAN ARP-spoof is intrusive and may be blocked — do not run
> it without permission.

## Offline operation & router credentials

If auto-pull fails (wrong router model, creds, or no network), paste your
router's DHCP client list into `router_clients.txt` (tab-separated:
`Hostname<TAB>MAC<TAB>IP`). **The tool works fully offline** — the file is
the authoritative source either way. Credentials for `--fetch-router` are
user-supplied (`--router-user` / `--router-pass`); nothing is hardcoded.

## How it uses Wireshark

`capture.py` detects `C:\Program Files\Wireshark\tshark.exe` and, when present,
runs it as the PRIMARY capture backend:

- `tshark -i <iface> -a duration:N -w out.pcap -F pcap -T fields -e ...`
  writes a byte-valid `.pcap` AND streams dissected rows (DNS query+response,
  TLS SNI, HTTP host/method/UA, QUIC labelled) in parallel.
- Runs **non-promiscuous** (`-p`) on Wi-Fi, which *preserves* TCP/UDP content
  (Windows promiscuous on Wi-Fi drops the L4 payload — the old scapy path's
  exact failure, now avoided).
- Falls back to scapy if Wireshark isn't installed.

**Honest scope (same as Wireshark):** on a switched Wi-Fi network your PC only
receives frames addressed to its own MAC + broadcasts, so *live* capture shows
this machine's traffic + broadcasts — not every other device's packets. To see
every device you need: monitor mode (admin + capable adapter), a mirrored/SPAN
port, or the opt-in ARP-spoof MITM (`sniff --arp-spoof`, admin + typed auth).
For plain visibility of *every device*, paste your router's DHCP table into
`router_clients.txt` — that is the authoritative device list regardless of
capture mode.

## What netmon adds over raw Wireshark

- Device discovery (ARP + ping + router DHCP) with vendor/OS/hostname.
- **Live per-device internet usage**: download/upload rate + cumulative totals
  for every device, persisted across runs (`usage.json`).
- Live cyberpunk web UI (http://localhost:8080) with device grid, usage table
  and packet feed. `netmon web` now auto-discovers the LAN and starts a
  continuous capture, so the page is populated without extra clicks.
- Detection engine: indicator match (Tor/DoH/RAT ports/suspicious TLDs),
  baseline deviation (new device / MAC-spoof), beaconing.
- Authorized red-team lab (ARP-spoof / deauth-sim) gated behind a whitelist +
  typed confirmation; hard refusals against your IP/gateway. No offensive
  capability runs without explicit authorization.
- One-click `.pcap` export that opens in real Wireshark.

### Reading the usage numbers (honest scope)

- **Host-only** (`netmon web` / `netmon_host`): the OS only delivers this
  PC's frames, so only this PC gets non-zero usage. That is the switched-LAN
  limit, not a bug.
- **Whole-LAN** (`netmon`, elevated + `YES-I-AM-AUTHORIZED`): all client
  traffic is routed through this host by the authorized ARP-spoof, so every
  connected device gets download/upload rates and totals.
- LAN-to-LAN traffic and broadcasts are excluded; bytes between a device and
  the gateway/public internet are counted.
- You can run both at once: keep `netmon web` on :8080 (host-only) and start
  the elevated `netmon_whole_lan_run.cmd`, which serves the same UI on :8081
  with all-device usage. Stop it with Ctrl+C in its console so the original
  ARP mappings are restored.

### Host names (why some show `?`)

ARP only gives MAC addresses. netmon now learns the real name from the frames
devices already broadcast, and caches it in `hostnames.json`:

- **DHCP** option 12 (host name) / option 81 (FQDN), keyed by the client MAC
  (this also works while the client is still on `0.0.0.0`). On a server ACK the
  name is attached to `dhcp.ip.your` (the client), never to the router.
- **mDNS** announcements and A/AAAA answers (`Samirs-iPhone.local -> 172.16.x.y`).
- **mDNS reverse lookup**: netmon actively asks each unnamed address for its
  `<ip>.in-addr.arpa` PTR record. Phones and Macs answer this even when they
  never announce anything and the router has no DNS entry.
- **NBNS** responses from Windows hosts, plus NetBIOS/reverse-DNS lookups run
  in the background for devices that still have no name.

A name appears as soon as the device answers or announces itself. The lookup
runs on the first scan and again on every 60 s rescan, so coverage fills in
within a minute or two. Names are overlaid at render time (`hostnames.json`),
so no restart is needed.

### Large subnets (/16, managed routers)

Some networks hand out addresses from a huge subnet (e.g. `172.16.39.171/16`
with a pfSense gateway). Sweeping all 65 534 addresses takes ~11 minutes and
made the UI look hung. netmon now pings a bounded window (this host's /24,
the gateway's /24 and a couple of live ARP-neighbour /24s, max 1024 hosts)
and relies on ARP/mDNS/DHCP for the rest. Discovery completes in seconds;
devices outside the window appear as they talk on the LAN.

If you own the router, feeding it real DHCP leases is still the most complete
source: run `netmon scan --fetch-router --router-user <user> --router-pass <pass>`
(or paste the DHCP table into `router_clients.txt`).

On a managed network you do not administer (the `172.16.x.x/16` pfSense case),
keep **host-only** mode. Discovery and host names work there because DHCP/mDNS/
NBNS are broadcast, but whole-LAN byte accounting needs the authorized
ARP-spoof; running that on someone else's network is disruptive and should not
be done without permission. In host-only mode every device is listed with its
name and only *this* PC shows non-zero usage, which is the honest limit.

### Recreate the whole-LAN setup from scratch

1. Install **Wireshark** (it bundles tshark + Npcap) and Python 3.11.
   `scapy` is in `pyproject.toml`; the bundled venv already has it.
2. Double-click `C:\Users\cy1in\netmon_whole_lan_run.cmd`. It **self-elevates**:
   approve the UAC prompt and the same script reopens in an Administrator
   console. (Launching it from a normal shell works too; you do not need to
   pre-open an admin prompt.) Any old instance on :8081 and stray `tshark` are
   stopped first, and startup output goes to `netmon_whole_lan.log`.
3. In the elevated console, type exactly `YES-I-AM-AUTHORIZED`.
   The console prints `ARP-spoof engaged: N client(s)` when the poison and
   the transparent forwarding bridge are live.
4. Open <http://127.0.0.1:8081>. The header shows `WHOLE-LAN ACTIVE`, and the
   `Internet usage per device` table lists every device with live ↓/↑ rates
   and cumulative totals.
5. Press **Ctrl+C** in that elevated console to stop. Three rounds of correct
   ARP replies are sent so phones/laptops fall back to the router immediately.

Verification from another terminal:

    curl http://127.0.0.1:8081/api/status
    curl http://127.0.0.1:8081/api/usage

The header trusts the *live* spoof status, so if the spoof dies mid-session it
switches to `ARP-SPOOF FAILED` instead of pretending to be active. Startup
blocks only for the bounded discovery sweep (~10 s on a `/16`); if the console
closes unexpectedly, read `C:\Users\cy1in\netmon_whole_lan.log` — it records
the admin check, gateway/self MACs, spoof client count and live spoof status.

Why this needs whole-LAN and not just `netmon web`:

- On a switched/Wi-Fi LAN the OS only delivers this PC's frames, so a plain
  host-only capture reports every other device as 0 B.
- ARP-spoofing puts this host in the path of each client's traffic. The
  spoof sends both ARP replies *and* ARP requests to the router, because
  some ISP routers ignore unsolicited replies but still refresh their cache
  from requests. A forwarding bridge re-sends the frames so devices stay
  online while their bytes are counted.
- netmon stores MACs dashed (`F8-3D-C6-...`). scapy only parses colon MACs,
  so `arpspoof._scapy_mac()` normalizes before building/sending packets.
  Without it scapy encodes the ASCII of the first six characters and every
  forged frame goes to a bogus address (silent no-op).
- The bridge rewrites the Ethernet source to this host's MAC; those copies
  are filtered out of accounting (`usage.is_forwarded_copy`) so a phone's
  bytes are never credited to this PC and devices are not re-learned as us.

## Commands

    python __main__.py scan                  # discover all LAN devices
    python __main__.py scan --simulate-devices   # seed [SIMULATED] demo devices (empty-LAN)
    python __main__.py scan --fetch-router       # pull router DHCP table (read-only)
    python __main__.py scan --fetch-router --router-url http://...  # probe a custom endpoint
    python __main__.py sniff [seconds]       # capture via tshark (host-only)
    python __main__.py sniff --with-demo 20  # generate traffic to visualize
    python __main__.py sniff --whole-lan     # promiscuous attempt
    python __main__.py sniff --arp-spoof    # opt-in whole-LAN (admin+auth)
    python __main__.py web                   # UI: auto-scan + continuous host-only capture
    python __main__.py web --with-demo      # UI with live demo feed
    python __main__.py web --fetch-router --router-user admin --router-pass '...'
    python __main__.py view [capture.pcap]   # offline Wireshark-style pcap summary
    python __main__.py compare               # accuracy vs the repo you sent

> Router credentials can also be supplied non-interactively through
> `NETMON_ROUTER_USER` / `NETMON_ROUTER_PASS` / `NETMON_ROUTER_URL`.
> The pull is read-only (same as opening the router admin page).

## Files

- `capture.py` / `dissect.py` — capture (tshark-primary) + content dissection
- `discover.py` — device discovery + identity + OUI vendor
- `detect.py` — detection engine
- `webview.py` — localhost UI server (Discovery + Traffic Analysis control panel)
- `usage.py` — per-device byte accounting + live rate (persisted to `usage.json`)
- `pcap_view.py` — offline pcap layer-tree / summary (wired to `netmon view`)
- `arpspoof.py` — authorized red-team MITM (gated)
- `router_fetch.py` — read-only router DHCP adapters (TP-Link Archer + luci stub + manual paste)
- `capture.pcap` / `packets_log.txt` / `devices.json` / `alerts.log` — artifacts
- `usage.json` — cumulative per-device download/upload totals
- `router_clients.txt` — paste DHCP table here for full device visibility

## Requirements

- Windows 10/11. Python 3.11.
- **Wireshark** (provides tshark + Npcap) — recommended, used automatically.
- scapy (fallback capture if Wireshark absent).
- `--arp-spoof` needs Administrator + typed authorization.
