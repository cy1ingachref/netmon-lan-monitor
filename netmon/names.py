"""names.py - accurate device host names, learned from live traffic.

Why this exists
---------------
A device's *name* is not in ARP and only sometimes in reverse DNS. Phones and
laptops do not answer NetBIOS, and this LAN's router does not register DHCP
leases in DNS. So netmon used to show every other device as "?".

Host names are however announced on the wire, and the capture already sees
those frames:

  * DHCP  - option 12 (host name) and option 81 (FQDN), with the client MAC
  * mDNS  - A/AAAA answers such as ``Samirs-iPhone.local -> 172.16.39.84``
  * NBNS  - NetBIOS name registrations/responses from Windows hosts
  * LLMNR - the query name a host resolves for itself

`capture._parse_tshark_row` feeds the relevant tshark fields here for every
packet. Updates are merged into ``hostnames.json`` (throttled, atomic) and
`discover.load_known_devices()` overlays them on the device inventory, so the
UI shows a real hostname as soon as any of those packets appears.

`refresh()` additionally performs bounded reverse-DNS / NetBIOS lookups for
devices that have not announced a name yet.
"""
from __future__ import annotations

import json
import os
import re
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

_HERE = os.path.dirname(os.path.abspath(__file__))
HOSTNAMES_DB = os.path.join(_HERE, "hostnames.json")
PCAP = os.path.join(_HERE, "capture.pcap")

_LOCK = threading.RLock()
_PENDING = {"ip": {}, "mac": {}}
_PENDING_META = {"ip": {}, "mac": {}}
_LAST_FLUSH = 0.0
_FLUSH_EVERY = 10.0
_LOOKUP_RUNNING = False

# Source priority. A DHCP client name or a NetBIOS/LLMNR answer is more
# authoritative than a passive mDNS/PTR name; reverse DNS is the weakest.
_SOURCE_RANK = {"dhcp": 5, "nbns": 4, "llmnr": 3, "mdns": 2, "rdns": 1}

# Labels that say "a device" but not which device. A specific name from a
# higher-priority source should replace them; a random mDNS UUID should not.
_GENERIC_NAME_BASES = {
    "android", "phone", "mobile", "pc", "computer", "laptop", "ipad", "iphone",
    "android device", "android phone", "android-phone", "windows pc",
    "macbook", "mac", "tablet", "watch", "speaker", "tv", "printer",
}
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def _is_generic_name(name: str) -> bool:
    n = _clean(name) or ""
    if not n:
        return False
    base = re.sub(r"[-_]?\d+$", "", n.lower())
    return base in _GENERIC_NAME_BASES


def _looks_like_device_uuid(name: str) -> bool:
    return bool(_UUID_RE.match((name or "").strip()))


def _better_name(new: str, old: str, new_source: str, old_source: str) -> bool:
    """Should the newly learned name replace the cached one?

    Higher-priority sources (DHCP/NBNS/LLMNR) beat passive mDNS/reverse DNS.
    Within the same source the first name wins, except when the old name is a
    generic label ("Android-2") and the new one is specific and not a random
    mDNS UUID.
    """
    new = _clean(new) or ""
    old = _clean(old) or ""
    if not new:
        return False
    if not old:
        return True
    nr = _SOURCE_RANK.get(new_source, 0)
    or_ = _SOURCE_RANK.get(old_source, 0)
    if nr != or_:
        return nr > or_
    if _is_generic_name(old) and not _is_generic_name(new) \
            and not _looks_like_device_uuid(new):
        return True
    return False

# Names that are protocol noise, not host names.
_BAD_NAMES = {
    "wpad", "localhost", "unknown", "isatap", "workgroup", "mshome",
    "_", "-", "iptv", "dns", "dhcp", "gateway", "router",
}

_SUFFIXES = (
    ".local", ".lan", ".home", ".home.arpa", ".localdomain", ".mshome.net",
    ".fritz.box", ".in-addr.arpa", ".ip6.arpa",
)


def _load() -> dict:
    try:
        with open(HOSTNAMES_DB, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            d.setdefault("ip", {})
            d.setdefault("mac", {})
            d.setdefault("_meta", {"ip": {}, "mac": {}})
            return d
    except Exception:
        pass
    return {"ip": {}, "mac": {}}


def _save(d: dict):
    try:
        tmp = HOSTNAMES_DB + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1, ensure_ascii=False)
        os.replace(tmp, HOSTNAMES_DB)
    except Exception:
        pass


def _norm_mac(mac: str) -> str:
    m = re.sub(r"[^0-9A-Fa-f]", "", (mac or "").upper())
    if len(m) != 12:
        return ""
    return "-".join(m[i:i + 2] for i in range(0, 12, 2))


def _is_lan_ip(ip: str) -> bool:
    try:
        o = [int(x) for x in ip.split(".")]
        if len(o) != 4:
            return False
    except Exception:
        return False
    if o[0] in (10, 127):
        return o[0] == 10
    if o[0] == 172 and 16 <= o[1] <= 31:
        return True
    if o[0] == 192 and o[1] == 168:
        return True
    if o[0] == 169 and o[1] == 254:
        return True
    return False


def _clean(raw: str) -> str:
    """Turn a raw protocol name into a display hostname ('' if unusable)."""
    if not raw:
        return ""
    n = raw.strip().strip('"').strip("'")
    # NetBIOS / LLMNR suffixes such as "NAME<00>" or "<00>NAME"
    n = re.sub(r"<[0-9A-Fa-f]{2}>", "", n).strip()
    n = n.rstrip(".")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", n):
        return ""                                    # an IP, not a name
    for suf in _SUFFIXES:
        if n.lower().endswith(suf):
            n = n[:-len(suf)]
            break
    n = n.strip(" .-")
    if not n or len(n) > 63:
        return ""
    low = n.lower()
    if low in _BAD_NAMES:
        return ""
    # Service records: "_googlecast._tcp", "ECF4..._remotepairing._tcp"
    if n.startswith("_") or "._tcp" in low or "._udp" in low or "._sub" in low:
        return ""
    if (re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", n)
            or re.fullmatch(r"[0-9A-Fa-f]{12}", n)):
        return ""                                    # looks like a MAC
    # Note: a UUID (8-4-4-4-12) is a valid mDNS host name, not a MAC, so it
    # intentionally survives this check.
    if n.count(".") > 2:
        # Reverse-DNS nibble names such as
        # "D.0.2.6.E.D.E.F.F.F.6.0.7.6.0.C..." are addresses, not host names.
        if re.fullmatch(r"(?:[0-9A-Fa-f]{1,4}\.){3,}[0-9A-Fa-f]{1,4}", n):
            return ""
        # A real FQDN (pc-12.corp.example.com) -> show the host label.
        n = n.split(".", 1)[0].strip()
    if re.fullmatch(r"(?:[0-9A-Fa-f]{1,4}\.){3,}[0-9A-Fa-f]{1,4}", n):
        return ""
    if not re.match(r"^[A-Za-z0-9\u00c0-\u024f][A-Za-z0-9 _.\u00c0-\u024f-]*$", n):
        return ""
    return n


def _put_ip(ip: str, name: str, source: str = "mdns"):
    name = _clean(name)
    if not name or not _is_lan_ip(ip or ""):
        return False
    source = source if source in _SOURCE_RANK else "mdns"
    with _LOCK:
        cur = _PENDING["ip"].get(ip)
        meta = _PENDING_META["ip"].get(ip) or {}
        if cur and not _better_name(name, cur, source, meta.get("source")):
            return False
        _PENDING["ip"][ip] = name
        _PENDING_META["ip"][ip] = {"name": name, "source": source, "ts": time.time()}
        return True


def _put_mac(mac: str, name: str, source: str = "mdns"):
    name = _clean(name)
    m = _norm_mac(mac)
    if not name or not m:
        return False
    source = source if source in _SOURCE_RANK else "mdns"
    with _LOCK:
        cur = _PENDING["mac"].get(m)
        meta = _PENDING_META["mac"].get(m) or {}
        if cur and not _better_name(name, cur, source, meta.get("source")):
            return False
        _PENDING["mac"][m] = name
        _PENDING_META["mac"][m] = {"name": name, "source": source, "ts": time.time()}
        return True


def _flush(force: bool = False):
    global _LAST_FLUSH
    now = time.time()
    with _LOCK:
        if not _PENDING["ip"] and not _PENDING["mac"]:
            return
        if not force and now - _LAST_FLUSH < _FLUSH_EVERY:
            return
        db = _load()
        meta_db = db.setdefault("_meta", {"ip": {}, "mac": {}})
        changed = False
        for ip, name in _PENDING["ip"].items():
            pm = _PENDING_META["ip"].get(ip) or {}
            old = db["ip"].get(ip)
            old_meta = (meta_db.get("ip") or {}).get(ip) or {}
            if old is None or _better_name(name, old, pm.get("source", "mdns"),
                                           old_meta.get("source")):
                db["ip"][ip] = name
                changed = True
                (meta_db.setdefault("ip", {}))[ip] = {
                    "name": name, "source": pm.get("source", "mdns"),
                    "ts": pm.get("ts", now)}
        for mac, name in _PENDING["mac"].items():
            pm = _PENDING_META["mac"].get(mac) or {}
            old = db["mac"].get(mac)
            old_meta = (meta_db.get("mac") or {}).get(mac) or {}
            if old is None or _better_name(name, old, pm.get("source", "mdns"),
                                           old_meta.get("source")):
                db["mac"][mac] = name
                changed = True
                (meta_db.setdefault("mac", {}))[mac] = {
                    "name": name, "source": pm.get("source", "mdns"),
                    "ts": pm.get("ts", now)}
        _PENDING["ip"].clear()
        _PENDING["mac"].clear()
        _PENDING_META["ip"].clear()
        _PENDING_META["mac"].clear()
        _LAST_FLUSH = now
        if changed:
            _save(db)


def observe(src="", dst="", eth_src="", hostname="", mac="", your_ip="",
            nbns="", nbns_resp="", dns_a="", dns_resp_name="", qry="",
            llmnr_q="", llmnr_a="", llmnr_resp=""):
    """Feed one parsed capture row. Cheap: returns immediately unless the row
    carries a name field."""
    if not (hostname or nbns or dns_a or llmnr_a
            or (llmnr_resp and llmnr_q) or qry):
        return
    src = (src or "").strip()
    changed = False

    # --- DHCP: option 12/81 + the client MAC (src is often 0.0.0.0) ---
    # Careful: in a DHCP ACK/OFFER the *server* is the source, but the hostname
    # option describes the *client*. `dhcp.ip.your` is the address being handed
    # out, so prefer it; only fall back to the source IP on client-sent packets
    # (src is the client's own address during renewals).
    if hostname:
        name = _clean(hostname)
        if name:
            changed |= _put_mac(mac, name, "dhcp")
            offered = (your_ip or "").strip()
            if offered and offered != "0.0.0.0" and _is_lan_ip(offered):
                changed |= _put_ip(offered, name, "dhcp")
            elif src and src != "0.0.0.0" and _is_lan_ip(src):
                changed |= _put_ip(src, name, "dhcp")

    # --- NBNS: only responses carry the responder's own registered name ---
    if nbns and str(nbns_resp).strip().lower() in ("true", "1"):
        changed |= _put_ip(src, nbns, "nbns")
        changed |= _put_mac(eth_src or mac, nbns, "nbns")

    # --- mDNS: A/AAAA answer maps an address to a host name ---
    if dns_a:
        ips = [x.strip() for x in dns_a.split(",") if x.strip()]
        names = [x for x in (dns_resp_name or "").split(",") if x.strip()]
        if ips and names:
            for i, ip in enumerate(ips):
                nm = names[i] if i < len(names) else names[0]
                changed |= _put_ip(ip, nm, "mdns")
            # The source MAC is the answering device; mapping it too keeps the
            # MAC-bound name when the IP is transient or changes via DHCP.
            if eth_src:
                changed |= _put_mac(eth_src, names[0], "mdns")

    # --- LLMNR: only answers carry the responder's own name (queries must
    # not label the querier with the name it was looking up) ---
    llmnr_is_resp = str(llmnr_resp).strip().lower() in ("true", "1", "yes")
    if llmnr_a or (llmnr_is_resp and llmnr_q):
        nm = _clean(llmnr_a or llmnr_q)
        if nm:
            changed |= _put_ip(src, nm, "llmnr")
            changed |= _put_mac(eth_src or mac, nm, "llmnr")

    if changed:
        _flush()


# ---------------------------------------------------------------------------
# mDNS: ask devices for their own name, and harvest announcements
# ---------------------------------------------------------------------------
_MDNS_GRP = "224.0.0.251"
_MDNS_PORT = 5353


def _local_lan_ip() -> str:
    """The address of the NIC that reaches the gateway (not VMware/WSL)."""
    try:
        from netmon import discover as _disc
        ip = _disc.detect_self()[0]
        if ip:
            return ip
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 53))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return ""


def _enc_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        if label:
            out += bytes([len(label)]) + label.encode("idna")
    return out + b"\x00"


def _dec_name(buf: bytes, off: int):
    labels = []
    while True:
        if off >= len(buf):
            return "", off
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", buf[off:off + 2])[0] & 0x3FFF
            sub, _ = _dec_name(buf, ptr)
            if sub:
                labels.append(sub)
            off += 2
            break
        off += 1
        labels.append(buf[off:off + ln].decode("utf-8", "replace"))
        off += ln
    return ".".join(labels), off


def _mdns_scan(ips, timeout: float = 3.5) -> dict:
    """Send reverse-PTR queries (and listen for announcements) over mDNS.

    This is how phones get named: they answer ``<ip>.in-addr.arpa`` with
    ``Samirs-iPhone.local`` even though the router's DNS knows nothing about
    them. Standard mDNS query, no spoofing, no admin rights.
    """
    ips = [ip for ip in ips if _is_lan_ip(ip)]
    if not ips:
        return {}
    bind_ip = _local_lan_ip()
    if not bind_ip:
        return {}
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind_ip, _MDNS_PORT))
        # Join the group on THIS interface; joining with INADDR_ANY can pick
        # a different NIC (VMware/WSL) and receive nothing.
        mreq = struct.pack("=4s4s", socket.inet_aton(_MDNS_GRP),
                           socket.inet_aton(bind_ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                     socket.inet_aton(bind_ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.settimeout(0.4)
        queries = []
        for ip in ips[:256]:
            rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
            q = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
            q += _enc_name(rev) + struct.pack("!HH", 12, 1)
            queries.append(q)
        # Two passes: mDNS responders apply known-answer / rate suppression, so
        # a second query catches the devices that skipped the first round.
        for _pass in range(2):
            for q in queries:
                try:
                    s.sendto(q, (_MDNS_GRP, _MDNS_PORT))
                except OSError:
                    pass
            if _pass == 0:
                time.sleep(0.8)
        found = {}
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            try:
                qd, an = struct.unpack("!HH", data[4:8])
                off = 12
                for _ in range(qd):
                    _, off = _dec_name(data, off)
                    off += 4
                for _ in range(an):
                    nm, off = _dec_name(data, off)
                    rtype, _rclass, _ttl, rdlen = struct.unpack(
                        "!HHIH", data[off:off + 10])
                    off += 10
                    if rtype == 12:                      # PTR -> host name
                        target, _ = _dec_name(data, off)
                        clean = _clean(target)
                        if clean:
                            found.setdefault(addr[0], clean)
                    elif rtype in (1, 28):               # A/AAAA -> address
                        ips_here = []
                        if rtype == 1 and rdlen == 4:
                            ips_here = [socket.inet_ntoa(data[off:off + 4])]
                        clean = _clean(nm)
                        if clean:
                            for a in ips_here:
                                found.setdefault(a, clean)
                    off += rdlen
            except Exception:
                continue
        return found
    except Exception:
        return {}
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def name_for(ip: str = "", mac: str = "") -> str:
    """Best cached name (pending first, then persisted)."""
    with _LOCK:
        if ip and _PENDING["ip"].get(ip):
            return _PENDING["ip"][ip]
        if mac and _PENDING["mac"].get(_norm_mac(mac)):
            return _PENDING["mac"][_norm_mac(mac)]
    db = _load()
    m = _norm_mac(mac)
    if m and db["mac"].get(m):
        return db["mac"][m]
    return db["ip"].get(ip or "", "")


def refresh(devices=None, max_lookups: int = 24, retry_after: float = 900.0):
    """Learn names from pending packets and, in the background, look up the
    devices that still have none (reverse DNS + NetBIOS). Never blocks."""
    _flush(force=True)
    global _LOOKUP_RUNNING
    if _LOOKUP_RUNNING:
        return
    devices = devices or {}
    todo = []
    all_unnamed = []
    for ip, val in devices.items():
        mac = ""
        if isinstance(val, dict):
            mac = val.get("mac") or ""
        elif isinstance(val, str):
            mac = val
        ip = (ip or "").strip()
        if not _is_lan_ip(ip):
            continue
        if name_for(ip, mac):
            continue
        all_unnamed.append((ip, mac))
    todo = all_unnamed[:max_lookups]
    if not all_unnamed:
        return

    def _work():
        global _LOOKUP_RUNNING, _LAST_FLUSH
        _LOOKUP_RUNNING = True
        try:
            from netmon import discover as _disc
            found = {}
            # 1) mDNS reverse PTR: the only source that names phones/Macs that
            #    never answer NetBIOS or the router's DNS. One socket, ~2.5 s.
            try:
                found.update(_mdns_scan([ip for ip, _m in all_unnamed[:256]]))
            except Exception:
                pass
            # 2) Reverse DNS / NetBIOS for whatever mDNS did not name.
            left = [(ip, mac) for ip, mac in todo if ip not in found]

            def one(item):
                ip, _mac = item
                try:
                    return ip, _disc.resolve_name(ip, retry_after=retry_after)
                except Exception:
                    return ip, ""

            if left:
                with ThreadPoolExecutor(max_workers=8) as ex:
                    for ip, nm in ex.map(one, left):
                        if nm:
                            found[ip] = nm
            with _LOCK:
                _PENDING["ip"].update(found)
                _LAST_FLUSH = 0.0       # force the next flush
            _flush(force=True)
        finally:
            _LOOKUP_RUNNING = False

    threading.Thread(target=_work, daemon=True).start()
