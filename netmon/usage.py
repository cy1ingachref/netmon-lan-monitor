"""usage.py - per-device internet usage accounting (bytes + live rate).

WHY THIS EXISTS
  The device grid answers "who is on my LAN?". This module answers the natural
  follow-up: "how much internet is each device using?".

HOW IT WORKS (honest scope)
  Every captured IP packet is attributed to the LAN device that sent it
  (upload / tx) or received it (download / rx), using the device IP + the
  Ethernet MAC when visible. Traffic between a LAN device and the gateway (or a
  public IP) counts as internet usage; LAN-to-LAN traffic, broadcasts and
  multicast are ignored.

  * HOST-ONLY capture (no admin): only THIS PC's traffic is visible, so only
    this PC gets live usage numbers. That is a physical limit of a switched
    Wi-Fi LAN, not a bug.
  * WHOLE-LAN capture (`netmon` as Administrator, authorized ARP-spoof): every
    LAN device's traffic passes through this host, so every device gets usage.

  Totals are cumulative and persisted to usage.json across restarts. Live
  rates are computed over a short sliding window (default 5 s).

The module is pure stdlib and side-effect free apart from usage.json, so it is
unit-testable without a NIC.
"""
from __future__ import annotations

import json
import os
import threading
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
USAGE_DB = os.path.join(_HERE, "usage.json")
DEVICES_DB = os.path.join(_HERE, "devices.json")

# Rate is computed over this many seconds of samples.
RATE_WINDOW = 5.0
# A device is shown as "idle" after this many seconds without packets.
IDLE_AFTER = 30.0
# Persist totals to disk at most this often.
FLUSH_EVERY = 2.0

_LOCK = threading.RLock()
_STATE = None          # {key: entry dict}
_HIST = {}             # {key: {"rx": [[t, n], ...], "tx": [...]}}
_IP_KEY = {}           # {"192.168.1.5": "AA:BB:.."} latest ip -> usage key
_LOADED_PATH = None
_LAST_FLUSH = 0.0
_LAST_SYNC = 0.0
_CACHED_DEVICES = {}
_GW_CACHE = ""
_GW_TS = 0.0


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _is_ipv4(s: str) -> bool:
    if not s or s.count(".") != 3:
        return False
    for part in s.split("."):
        if not part.isdigit() or not 0 <= int(part) <= 255:
            return False
    return True


def _is_private(s: str) -> bool:
    """RFC1918 + link-local + loopback + CGNAT."""
    if not _is_ipv4(s):
        return False
    o = [int(x) for x in s.split(".")]
    if o[0] == 10 or o[0] == 127:
        return True
    if o[0] == 172 and 16 <= o[1] <= 31:
        return True
    if o[0] == 192 and o[1] == 168:
        return True
    if o[0] == 169 and o[1] == 254:
        return True
    if o[0] == 100 and 64 <= o[1] <= 127:
        return True
    return False


def _is_routable_lan(s: str) -> bool:
    """True for a normal LAN address we want to display (not 169.254/loopback)."""
    return (_is_private(s) and not s.startswith("169.254.")
            and not s.startswith("127."))


def _is_broadcast_or_multicast(s: str) -> bool:
    if not _is_ipv4(s):
        return True
    o = [int(x) for x in s.split(".")]
    if 224 <= o[0] <= 239:            # multicast
        return True
    if s == "255.255.255.255":
        return True
    if o[3] == 255:                    # common subnet broadcast
        return True
    if o[0] == 0:
        return True
    return False


def _valid_mac(m: str) -> bool:
    if not m:
        return False
    m = m.strip().upper()
    if m in ("?", "UNKNOWN"):
        return False
    hexpart = m.replace(":", "").replace("-", "")
    return len(hexpart) == 12 and all(c in "0123456789ABCDEF" for c in hexpart)


def _norm_mac(m: str) -> str:
    # Dashes are the canonical separator used by discover.device_key/devices.json.
    return m.replace(":", "-").upper() if m else "?"


def _device_key(ip: str, mac: str = "") -> str:
    """Prefer the MAC (stable across DHCP renewals), fall back to the IP."""
    mac = _norm_mac(mac)
    if _valid_mac(mac):
        return mac
    return ip


_LOCAL_MAC_CACHE = {}


def _local_mac_for(ip: str) -> str:
    """This host's adapter MAC for `ip` (cached; ipconfig is not cheap)."""
    if not ip:
        return ""
    if ip not in _LOCAL_MAC_CACHE:
        try:
            from netmon import discover
            _LOCAL_MAC_CACHE[ip] = _norm_mac(discover.local_mac(ip))
        except Exception:
            _LOCAL_MAC_CACHE[ip] = ""
    return _LOCAL_MAC_CACHE[ip]


def is_forwarded_copy(rec: dict, my_ip: str = "") -> bool:
    """True when a capture row is the bridge's re-sent copy of a device frame.

    The ARP-spoof forwarding bridge rewrites Ether.src to THIS host's MAC and
    re-transmits. tshark captures that copy too, so without this filter the
    LAN device would be re-learned as "us" and its bytes credited to the host.
    """
    src = (rec.get("src") or "").strip()
    if not src or not my_ip or src == my_ip:
        return False
    eth = _norm_mac(rec.get("eth_src") or "")
    mine = _local_mac_for(my_ip)
    return bool(mine and eth == mine)


def _now_str(now: float | None = None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now or time.time()))


def _gateway() -> str:
    """Cached IPv4 default gateway (read-only OS introspection)."""
    global _GW_CACHE, _GW_TS
    now = time.time()
    if _GW_CACHE and now - _GW_TS < 60:
        return _GW_CACHE
    try:
        from netmon import discover
        _GW_CACHE = discover.get_ipv4_gateway() or ""
    except Exception:
        _GW_CACHE = ""
    _GW_TS = now
    return _GW_CACHE


def _read_devices_db() -> dict:
    # Route through discovery so names learned from DHCP/mDNS/NBNS
    # (hostnames.json) are overlaid on devices.json here too.
    try:
        from netmon import discover
        return discover.load_known_devices()
    except Exception:
        pass
    try:
        with open(DEVICES_DB, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _merge_meta(dst: dict, src: dict):
    """Copy metadata without ever downgrading a known MAC/name/vendor."""
    for f in ("ip", "mac", "name", "vendor", "role"):
        v = src.get(f)
        if not v:
            continue
        if f == "mac":
            # Never swap one valid MAC for a different one: rows are keyed by
            # MAC, and overwriting here made two distinct rows share a MAC (and
            # then look like duplicates of one device). Only fill a missing or
            # placeholder MAC.
            if _valid_mac(v) and not _valid_mac(dst.get(f)):
                dst[f] = v
            continue
        if f == "ip":
            # A link-local/transient address must not replace a usable LAN IP.
            if not dst.get(f) or _is_routable_lan(v):
                dst[f] = v
            continue
        cur = dst.get(f)
        if not cur or cur in ("?", "", "unknown"):
            dst[f] = v


# ---------------------------------------------------------------------------
# state management
# ---------------------------------------------------------------------------
def _canonicalize_locked():
    """Merge duplicate/stale entries and drop non-LAN (public IP) noise.

    Two writers can create the same device under different keys: discovery uses
    dashed MACs, tshark used to hand us colon MACs, and an IP-keyed placeholder
    can coexist with the real MAC entry. This folds all of them into one row
    keyed like devices.json (dashed MAC, else IP) and discards entries that were
    accidentally attributed to a public address.
    """
    merged = {}
    for key, e in list(_STATE.items()):
        ip = (e.get("ip") or "").strip()
        if not _is_private(ip):
            # Public/empty IPs are not a LAN device; drop them.
            _STATE.pop(key, None)
            _HIST.pop(key, None)
            continue
        ck = _device_key(ip, e.get("mac", ""))
        dst = merged.get(ck)
        if dst is None:
            e["key"] = ck
            merged[ck] = e
        else:
            dst["rx_bytes"] = int(dst.get("rx_bytes", 0)) + int(e.get("rx_bytes", 0))
            dst["tx_bytes"] = int(dst.get("tx_bytes", 0)) + int(e.get("tx_bytes", 0))
            for f in ("name", "vendor", "role", "last_seen"):
                if e.get(f) and (not dst.get(f) or dst.get(f) in ("?", "", "unknown")):
                    dst[f] = e[f]
            if not dst.get("first_seen"):
                dst["first_seen"] = e.get("first_seen", "")
    # Fold IP-only rows into a row for the same IP that knows the real MAC.
    # Without this, traffic captured before/after the MAC was learned is split
    # across two rows and the UI shows the same device twice.
    by_ip = {}
    for k, e in merged.items():
        ip = e.get("ip") or ""
        if ip and _valid_mac(e.get("mac", "")):
            by_ip.setdefault(ip, k)
    for k in list(merged):
        e = merged[k]
        if _valid_mac(e.get("mac", "")):
            continue
        tgt = by_ip.get(e.get("ip") or "")
        if not tgt or tgt == k:
            continue
        dst = merged[tgt]
        dst["rx_bytes"] = int(dst.get("rx_bytes", 0)) + int(e.get("rx_bytes", 0))
        dst["tx_bytes"] = int(dst.get("tx_bytes", 0)) + int(e.get("tx_bytes", 0))
        for f in ("name", "vendor", "role", "last_seen"):
            if e.get(f) and (not dst.get(f) or dst.get(f) in ("?", "", "unknown")):
                dst[f] = e[f]
        dh = _HIST.setdefault(tgt, {"rx": [], "tx": []})
        sh = _HIST.pop(k, {"rx": [], "tx": []})
        for side in ("rx", "tx"):
            dh[side].extend(sh.get(side, []))
        del merged[k]

    # Merge rate history for folded keys.
    hist = {}
    for key in list(_HIST):
        e = _STATE.get(key)
        ck = _device_key((e or {}).get("ip", ""), (e or {}).get("mac", ""))
        h = hist.setdefault(ck, {"rx": [], "tx": []})
        for side in ("rx", "tx"):
            h[side].extend((_HIST.get(key) or {}).get(side, []))
    _STATE.clear()
    _STATE.update(merged)
    _HIST.clear()
    _HIST.update(hist)
    _IP_KEY.clear()
    for key, e in _STATE.items():
        if e.get("ip"):
            _IP_KEY[e["ip"]] = key


def _ensure_loaded_locked():
    """Load usage totals from disk once (or after USAGE_DB is repointed)."""
    global _STATE, _LOADED_PATH, _CACHED_DEVICES
    if _STATE is not None and _LOADED_PATH == USAGE_DB:
        return
    _STATE = {}
    _HIST.clear()
    _IP_KEY.clear()
    _LOADED_PATH = USAGE_DB
    try:
        with open(USAGE_DB, "r", encoding="utf-8") as f:
            raw = json.load(f)
        devs = raw.get("devices", raw) if isinstance(raw, dict) else {}
        if isinstance(devs, dict):
            for k, v in devs.items():
                if not isinstance(v, dict):
                    continue
                _STATE[str(k)] = {
                    "key": v.get("key") or str(k),
                    "ip": v.get("ip", ""),
                    "mac": v.get("mac", "?"),
                    "name": v.get("name", "?"),
                    "vendor": v.get("vendor", "?"),
                    "role": v.get("role", ""),
                    "rx_bytes": int(v.get("rx_bytes", 0) or 0),
                    "tx_bytes": int(v.get("tx_bytes", 0) or 0),
                    "first_seen": v.get("first_seen", ""),
                    "last_seen": v.get("last_seen", ""),
                }
    except Exception:
        pass
    _canonicalize_locked()
    _CACHED_DEVICES = _read_devices_db()


def _save_locked():
    try:
        payload = {"version": 1, "devices": _STATE}
        tmp = USAGE_DB + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        os.replace(tmp, USAGE_DB)
    except Exception:
        pass


def save_usage():
    """Force a synchronous flush (also used by tests)."""
    with _LOCK:
        _ensure_loaded_locked()
        _save_locked()


def reset_usage():
    """Forget all totals (tests / a deliberate fresh start)."""
    global _STATE, _LOADED_PATH, _LAST_FLUSH, _LAST_SYNC
    with _LOCK:
        _STATE = {}
        _HIST.clear()
        _IP_KEY.clear()
        _LOADED_PATH = USAGE_DB
        _LAST_FLUSH = 0.0
        _LAST_SYNC = 0.0
        try:
            if os.path.exists(USAGE_DB):
                os.remove(USAGE_DB)
        except Exception:
            pass


def _entry_locked(key: str, ip: str = "", mac: str = "") -> dict:
    e = _STATE.get(key)
    if e is None:
        e = {
            "key": key, "ip": ip, "mac": _norm_mac(mac),
            "name": "?", "vendor": "?", "role": "",
            "rx_bytes": 0, "tx_bytes": 0,
            "first_seen": _now_str(), "last_seen": "",
        }
        _STATE[key] = e
    if ip and not e.get("ip"):
        # Bind a MAC-keyed row to the first usable address it appears with.
        # Later frames can carry a transient/forwarded source IP (the spoof
        # bridge, a router with several interfaces); letting them overwrite
        # this moved one device's totals onto another address. The authoritative
        # IP is re-applied from devices.json in _sync_devices_locked().
        e["ip"] = ip
    if _valid_mac(mac):
        e["mac"] = _norm_mac(mac)
    return e


def _sync_devices_locked(force: bool = False):
    """Merge metadata (name/vendor/role) from devices.json, and migrate
    IP-keyed usage entries to their stable MAC key when a MAC becomes known."""
    global _CACHED_DEVICES, _LAST_SYNC
    now = time.time()
    if not force and now - _LAST_SYNC < 2.0:
        return
    _LAST_SYNC = now
    db = _read_devices_db()
    _CACHED_DEVICES = db
    by_ip = {}
    for dbkey, d in db.items():
        if not isinstance(d, dict):
            continue
        ip = d.get("ip") or ""
        if ip:
            prev = by_ip.get(ip)
            # Prefer the real-MAC entry over an IP-keyed placeholder.
            if (prev is None
                    or (not _valid_mac(prev[1].get("mac"))
                        and _valid_mac(d.get("mac")))):
                by_ip[ip] = (dbkey, d)
        # metadata for an existing usage entry
        if dbkey in _STATE:
            _merge_meta(_STATE[dbkey], d)
            # devices.json is refreshed from live ARP, so its IP wins over a
            # stale/link-local IP the usage row may have picked up.
            ip_db = d.get("ip") or ""
            if _is_routable_lan(ip_db):
                _STATE[dbkey]["ip"] = ip_db
    for ip, (dbkey, d) in by_ip.items():
        _IP_KEY[ip] = dbkey
    # Migrate entries that were keyed by IP before the MAC was known.
    for ip in list(_IP_KEY):
        if ip in _STATE:
            dbkey = _IP_KEY[ip]
            if dbkey != ip and dbkey not in _STATE:
                _STATE[dbkey] = _STATE.pop(ip)
                _STATE[dbkey]["key"] = dbkey
                _HIST[dbkey] = _HIST.pop(ip, {"rx": [], "tx": []})
                if dbkey in db:
                    _merge_meta(_STATE[dbkey], db[dbkey])
            elif dbkey != ip and dbkey in _STATE:
                # merge counters into the MAC-keyed entry
                src = _STATE.pop(ip)
                dst = _STATE[dbkey]
                dst["rx_bytes"] += src.get("rx_bytes", 0)
                dst["tx_bytes"] += src.get("tx_bytes", 0)
                _HIST.pop(ip, None)
    # The router's MAC belongs at the router's IP only. Under ARP-spoof a
    # forwarded frame can bind that MAC to a client address, which otherwise
    # showed "Router" as a client and gave the gateway someone else's IP.
    gw_ip, gw_mac = "", ""
    try:
        gw_ip = _gateway()
        # The devices DB has the router's real MAC. Reading the ARP table here
        # would spawn `arp -a` while holding the usage lock (the UI's /api/usage
        # could wait seconds behind it), so use the cached gateway IP and the
        # already-known router MAC from devices.json instead.
        for d in db.values():
            if not isinstance(d, dict):
                continue
            if d.get("ip") == gw_ip and _valid_mac(d.get("mac")):
                gw_mac = _norm_mac(d.get("mac"))
                break
    except Exception:
        pass
    if gw_ip and _valid_mac(gw_mac):
        # Only the exact gateway IP+MAC pair is the router. A router MAC
        # observed on a client IP (ARP-spoof/forwarding leftover) must not
        # inherit the Router label; clearing it lets the device metadata
        # merge below restore the real client name.
        for e in _STATE.values():
            mac = _norm_mac(e.get("mac") or "")
            if e.get("ip") == gw_ip and mac == gw_mac:
                e["ip"] = gw_ip
                e["name"] = "Router"
                e["role"] = "gateway"
            else:
                if e.get("role") == "gateway":
                    e["role"] = ""
                if (e.get("name") or "") == "Router":
                    e["name"] = "?"
    # Enrich entries that have an IP but were not matched above.
    for e in _STATE.values():
        ip = e.get("ip") or ""
        if ip in by_ip:
            _merge_meta(e, by_ip[ip][1])
    # Re-key rows whose MAC became known after the row was created (e.g. it was
    # first seen as an IP-only placeholder), folding them into the MAC-keyed row
    # so the same device can never appear twice in the UI.
    for k in list(_STATE):
        # Never re-key/merge a row that is already keyed by a valid MAC: a
        # transient wrong IP (e.g. from forwarded ARP-spoof frames) must not
        # move one physical device's cumulative bytes onto another device.
        if _valid_mac(k):
            continue
        e = _STATE[k]
        nk = _device_key(e.get("ip", ""), e.get("mac", ""))
        if nk == k:
            continue
        dst = _STATE.get(nk)
        if dst is None:
            _STATE[nk] = _STATE.pop(k)
            _STATE[nk]["key"] = nk
            _HIST[nk] = _HIST.pop(k, {"rx": [], "tx": []})
        else:
            src = _STATE.pop(k)
            dst["rx_bytes"] = int(dst.get("rx_bytes", 0)) + int(src.get("rx_bytes", 0))
            dst["tx_bytes"] = int(dst.get("tx_bytes", 0)) + int(src.get("tx_bytes", 0))
            for f in ("first_seen", "last_seen"):
                if src.get(f) and (not dst.get(f) or src[f] > dst[f]):
                    dst[f] = src[f]
            sh = _HIST.pop(k, None)
            if sh:
                dh = _HIST.setdefault(nk, {"rx": [], "tx": []})
                for side in ("rx", "tx"):
                    dh[side].extend(sh.get(side, []))
        if e.get("ip"):
            _IP_KEY[e["ip"]] = nk


def _resolve_key_locked(ip: str, mac_hint: str = "") -> str:
    k = _IP_KEY.get(ip)
    if k:
        return k
    if _valid_mac(mac_hint):
        return _norm_mac(mac_hint)
    return ip


def _bump_locked(ip: str, mac_hint: str, direction: str, n: int, now: float):
    key = _resolve_key_locked(ip, mac_hint)
    e = _entry_locked(key, ip, mac_hint)
    _IP_KEY[ip] = key
    if direction == "rx":
        e["rx_bytes"] = int(e.get("rx_bytes", 0)) + n
    else:
        e["tx_bytes"] = int(e.get("tx_bytes", 0)) + n
    e["last_seen"] = _now_str(now)
    h = _HIST.setdefault(key, {"rx": [], "tx": []})
    h[direction].append([now, n])
    cutoff = now - RATE_WINDOW
    for side in ("rx", "tx"):
        arr = h[side]
        if len(arr) > 1 and arr[0][0] < cutoff:
            h[side] = [x for x in arr if x[0] >= cutoff]


def _rate_locked(key: str, now: float) -> tuple:
    h = _HIST.get(key) or {"rx": [], "tx": []}
    cutoff = now - RATE_WINDOW
    vals = {}
    for side in ("rx", "tx"):
        vals[side] = sum(n for t, n in h.get(side, []) if t >= cutoff) / RATE_WINDOW
    return vals["rx"], vals["tx"]


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------
def ingest_record(rec: dict, my_ip: str = "", gateway_ip: str = "",
                  ts: float | None = None):
    """Account one dissected packet record ({src,dst,length,eth_src,eth_dst}).

    `ts` is the packet's capture timestamp (wall clock). The tshark path passes
    it so a burst/late line still lands in the right 5s rate window instead of
    being stamped with the time the Python loop got to it.
    """
    try:
        n = int(rec.get("length") or 0)
    except Exception:
        n = 0
    if n <= 0:
        return
    src = (rec.get("src") or "").strip()
    dst = (rec.get("dst") or "").strip()
    if not _is_ipv4(src) or not _is_ipv4(dst):
        return
    if is_forwarded_copy(rec, my_ip):
        return
    if _is_broadcast_or_multicast(dst):
        return
    gw = gateway_ip or _gateway()
    src_lan = _is_private(src) and src != gw
    dst_lan = _is_private(dst) and dst != gw
    # LAN <-> LAN traffic (printers, NAS, phone-to-laptop) is not internet use.
    if src_lan and dst_lan:
        return
    # Neither side is a LAN host -> not attributable to a device.
    if not src_lan and not dst_lan:
        return
    now = float(ts) if ts is not None else time.time()
    with _LOCK:
        _ensure_loaded_locked()
        _sync_devices_locked()
        if src_lan:
            _bump_locked(src, rec.get("eth_src", ""), "tx", n, now)
        else:
            # Download: under ARP-spoof the Ethernet destination is often the
            # attacker's MAC, so prefer the IP -> device mapping.
            _bump_locked(dst, "", "rx", n, now)
        global _LAST_FLUSH
        if now - _LAST_FLUSH >= FLUSH_EVERY:
            _LAST_FLUSH = now
            _save_locked()


def ingest_records(records, my_ip: str = "", gateway_ip: str = ""):
    for r in records or []:
        ingest_record(r, my_ip=my_ip, gateway_ip=gateway_ip)
    save_usage()


_PUBLISHED_LOCK = threading.Lock()
_PUBLISHED = None
_PUBLISHER = None
_PUBLISHER_STOP = threading.Event()


def _publish_snapshot(rows: list) -> None:
    global _PUBLISHED
    with _PUBLISHED_LOCK:
        _PUBLISHED = rows


def _start_publisher() -> None:
    global _PUBLISHER
    if _PUBLISHER is not None and _PUBLISHER.is_alive():
        return
    _PUBLISHER_STOP.clear()

    def _loop():
        while not _PUBLISHER_STOP.is_set():
            try:
                _publish_snapshot(snapshot(sync=False))
            except Exception:
                pass
            _PUBLISHER_STOP.wait(1.0)

    _PUBLISHER = threading.Thread(target=_loop, name="usage-publisher",
                                 daemon=True)
    _PUBLISHER.start()


def snapshot_cached() -> list:
    """Fast /api/usage path: return the last published snapshot.

    Building a fresh snapshot takes the usage lock, which the capture thread
    holds while refreshing device metadata (seconds on slow disks/ARP).
    The publisher refreshes ~1/s off the poll path; the UI sees rates at most
    a couple of seconds old while /api/usage stays flat.
    """
    _start_publisher()
    with _PUBLISHED_LOCK:
        if _PUBLISHED is not None:
            return _PUBLISHED
    rows = snapshot(sync=False)
    _publish_snapshot(rows)
    return rows


def snapshot(devices: dict = None, sync: bool = True) -> list:
    """Return a list of devices with totals + live rates, sorted by usage."""
    now = time.time()
    with _LOCK:
        _ensure_loaded_locked()
        if sync:
            _sync_devices_locked(force=True)
        if devices is None:
            devices = _CACHED_DEVICES
        db = devices or {}
        out = {}
        for key, e in _STATE.items():
            rx_rate, tx_rate = _rate_locked(key, now)
            d = dict(e)
            d["rx_rate"] = round(rx_rate, 1)
            d["tx_rate"] = round(tx_rate, 1)
            d["rx_total"] = int(e.get("rx_bytes", 0))
            d["tx_total"] = int(e.get("tx_bytes", 0))
            d["idle"] = not e.get("last_seen")
            out[key] = d
        # Include discovered devices that have no captured traffic yet, so the
        # table always mirrors the device grid (zero usage is meaningful).
        for key, d in db.items():
            if not isinstance(d, dict) or key in out:
                continue
            ip = d.get("ip") or ""
            if not ip:
                continue
            out[key] = {
                "key": key, "ip": ip, "mac": d.get("mac", "?"),
                "name": d.get("name", "?"), "vendor": d.get("vendor", "?"),
                "role": d.get("role", ""),
                "rx_rate": 0.0, "tx_rate": 0.0,
                "rx_total": 0, "tx_total": 0,
                "first_seen": d.get("first_seen", ""),
                "last_seen": d.get("last_seen", ""),
                "idle": True,
            }
        rows = _collapse_rows_by_ip(list(out.values()))
    rows.sort(key=lambda d: (d["rx_rate"] + d["tx_rate"],
                             d["rx_total"] + d["tx_total"],
                             d.get("ip", "")), reverse=True)
    _publish_snapshot(rows)
    return rows


def _collapse_rows_by_ip(rows: list) -> list:
    """One row per IP: fold MAC-rotation / DHCP-lease duplicates together.

    A phone with a private (randomized) Wi-Fi MAC, or a client that renewed
    into a new lease, can end up with two usage rows that both map to the same
    address after metadata sync. Showing both splits that device's totals and
    makes it look like two devices. An IP can only belong to one live client,
    so merge the counters and keep the freshest identity. Rows without an IP
    are left untouched.
    """
    by_ip = {}
    out = []
    for d in rows:
        ip = (d or {}).get("ip") or ""
        if not ip:
            out.append(d)
            continue
        cur = by_ip.get(ip)
        if cur is None:
            by_ip[ip] = d
            out.append(d)
            continue
        cur["rx_total"] = int(cur.get("rx_total", 0)) + int(d.get("rx_total", 0))
        cur["tx_total"] = int(cur.get("tx_total", 0)) + int(d.get("tx_total", 0))
        cur["rx_rate"] = round(float(cur.get("rx_rate", 0))
                                + float(d.get("rx_rate", 0)), 1)
        cur["tx_rate"] = round(float(cur.get("tx_rate", 0))
                                + float(d.get("tx_rate", 0)), 1)
        if (d.get("last_seen") or "") > (cur.get("last_seen") or ""):
            # Newest identity wins (name/vendor/MAC belong to the live client).
            for f in ("name", "vendor", "mac", "key", "last_seen"):
                if d.get(f):
                    cur[f] = d[f]
        elif not cur.get("name") or cur.get("name") in ("?", "", "unknown"):
            for f in ("name", "vendor"):
                if d.get(f) and d[f] not in ("?", "", "unknown"):
                    cur[f] = d[f]
        first = [x for x in (cur.get("first_seen"), d.get("first_seen")) if x]
        if first:
            cur["first_seen"] = min(first)
        cur["idle"] = bool(cur.get("idle")) and bool(d.get("idle"))
    return out


def global_rate(rows: list = None) -> tuple:
    """(download bytes/s, upload bytes/s) summed across all devices."""
    rows = snapshot() if rows is None else rows
    return (round(sum(d.get("rx_rate", 0) for d in rows), 1),
            round(sum(d.get("tx_rate", 0) for d in rows), 1))


def format_bytes(n) -> str:
    """Human-readable byte count (used by the CLI/tests)."""
    try:
        n = float(n)
    except Exception:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(n)} B"
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"
