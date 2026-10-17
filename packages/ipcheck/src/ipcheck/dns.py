"""DNS lookups, email checks, and DNSBL blocklists."""
import concurrent.futures
import ipaddress
import random
import re
import socket
import struct
import time

from .net import clean_target, http_get, is_ip, resolve, run_with_timeout
from .output import bad, dim, good, row, say, section, warn

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
QNAMES = {v: k for k, v in QTYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _read_name(msg: bytes, off: int):
    labels, end, hops = [], None, 0
    while True:
        l = msg[off]
        if l == 0:
            off += 1
            break
        if l & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((l & 0x3F) << 8) | msg[off + 1]
            hops += 1
            if hops > 30:
                raise ValueError("DNS compression loop")
            continue
        off += 1
        labels.append(msg[off:off + l].decode(errors="replace"))
        off += l
    return ".".join(labels), (end if end is not None else off)


def build_dns_query(name: str, qtype: int) -> bytes:
    hdr = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(b)]) + b for b in (lab.encode("idna") for lab in name.rstrip(".").split(".")))
    return hdr + q + b"\x00" + struct.pack(">HH", qtype, 1)


def parse_dns_response(msg: bytes):
    _tid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        _n, off = _read_name(msg, off)
        off += 4
    answers = []
    for _ in range(an):
        _n, off = _read_name(msg, off)
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        if rtype == 1 and rdlen == 4:
            text = socket.inet_ntoa(rdata)
        elif rtype == 28 and rdlen == 16:
            text = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (2, 5):
            text = _read_name(msg, off)[0]
        elif rtype == 15:
            text = f"{struct.unpack('>H', rdata[:2])[0]} {_read_name(msg, off + 2)[0]}"
        elif rtype == 16:
            parts, i = [], 0
            while i < len(rdata):
                n = rdata[i]
                parts.append(rdata[i + 1:i + 1 + n].decode(errors="replace"))
                i += 1 + n
            text = "".join(parts)
        else:
            text = f"({len(rdata)} bytes)"
        answers.append((QNAMES.get(rtype, str(rtype)), ttl, text))
        off += rdlen
    return flags & 0xF, bool(flags & 0x200), answers


def query_dns(name: str, qtype: str, server: str, timeout: float = 3.0):
    """Returns (rcode, answers, ms). Raises OSError on timeout/failure."""
    q = build_dns_query(name, QTYPES[qtype])
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    start = time.perf_counter()
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        msg, _ = s.recvfrom(4096)
    rcode, truncated, answers = parse_dns_response(msg)
    if truncated:  # retry over TCP
        with socket.create_connection((server, 53), timeout=timeout) as s:
            s.sendall(struct.pack(">H", len(q)) + q)
            ln = struct.unpack(">H", s.recv(2))[0]
            buf = b""
            while len(buf) < ln:
                chunk = s.recv(ln - len(buf))
                if not chunk:
                    break
                buf += chunk
        rcode, _t, answers = parse_dns_response(buf)
    return rcode, answers, (time.perf_counter() - start) * 1000


def system_resolver() -> str:
    """First nameserver from /etc/resolv.conf, else Cloudflare."""
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and is_ip(parts[1].split("%")[0]):
                    return parts[1]
    except OSError:
        pass
    return "1.1.1.1"


def lookup_txt(name: str):
    """TXT strings for a name using the system resolver, falling back to 1.1.1.1."""
    for server in (system_resolver(), "1.1.1.1"):
        try:
            rcode, answers, _ms = query_dns(name, "TXT", server)
        except (OSError, ValueError, struct.error):
            continue
        if rcode in (0, 3):  # NOERROR / NXDOMAIN (name has no records)
            return [a[2] for a in answers if a[0] == "TXT"]
    return None
def cmd_dns(host: str, server=None, qtype: str = "A") -> None:
    host = clean_target(host)
    qtype = qtype.upper()
    if qtype not in QTYPES:
        say(f"Unsupported type '{qtype}'. Use one of: {', '.join(QTYPES)}")
        return
    resolvers = ([("Custom", server)] if server else
                 [("System", system_resolver()), ("Cloudflare", "1.1.1.1"),
                  ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9")])
    section(f"DNS {qtype} for {host}")
    answer_sets = []
    for label, srv in resolvers:
        try:
            rcode, answers, ms = query_dns(host, qtype, srv)
        except (OSError, ValueError, struct.error) as e:
            row(f"{label} {srv}", f"failed ({e})", bad)
            continue
        if rcode != 0:
            row(f"{label} {srv}", f"{RCODES.get(rcode, rcode)} ({ms:.0f} ms)", warn)
            continue
        vals = [f"{t} {d}" if t != qtype else d for t, _ttl, d in answers] or ["(no records)"]
        answer_sets.append(frozenset(d for t, _x, d in answers if t == qtype))
        row(f"{label} {srv}", f"{'; '.join(vals)}  ({ms:.0f} ms)")
    if len(set(answer_sets)) > 1:
        row("Note", "resolvers returned different answers (normal for CDNs, suspicious otherwise)", warn)


def cmd_email(domain: str) -> None:
    d = clean_target(domain)
    section(f"Email DNS checks for {d}")
    # MX
    mx, rcode = None, None
    for srv in (system_resolver(), "1.1.1.1"):
        try:
            rcode, ans, _ms = query_dns(d, "MX", srv)
        except (OSError, ValueError, struct.error):
            continue
        if rcode in (0, 3):
            mx = [a[2] for a in ans if a[0] == "MX"]
            break
    if mx is None:
        say("Error: DNS lookups failed (check your connection).")
        return
    if rcode == 3:
        say(bad(f"Error: the domain '{d}' does not exist (NXDOMAIN)."))
        return
    for m in sorted(mx):
        row("MX", m)
    if not mx:
        row("MX", "none - this domain cannot receive email", warn)

    txt = lookup_txt(d) or []
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    if not spf:
        row("SPF", "missing", bad)
    else:
        strict = "-all" in spf
        soft = "~all" in spf
        weak = "+all" in spf or "?all" in spf
        row("SPF", spf, bad if weak else good if strict else warn)
        row("SPF policy", "reject (-all)" if strict else "soft fail (~all)" if soft else
            "weak / permissive" if weak else "no 'all' mechanism", good if strict else warn)

    dmarc = next((t for t in (lookup_txt("_dmarc." + d) or []) if t.lower().startswith("v=dmarc1")), None)
    if not dmarc:
        row("DMARC", "missing", bad)
    else:
        m = re.search(r"\bp=(\w+)", dmarc)
        pol = m.group(1).lower() if m else "?"
        row("DMARC", dmarc, good if pol in ("quarantine", "reject") else warn)
        row("DMARC policy", pol + ("  (monitoring only)" if pol == "none" else ""),
            good if pol in ("quarantine", "reject") else warn)

    found_dkim = []
    for sel in ("default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp"):
        t = lookup_txt(f"{sel}._domainkey.{d}") or []
        for x in t:
            xl = x.lower().replace(" ", "")
            # empty p= means the key was revoked / placeholder
            if "v=dkim1" in xl and "p=" in xl and not xl.endswith("p=") and "p=;" not in xl:
                found_dkim.append(sel)
                break
    row("DKIM", ("found selectors: " + ", ".join(found_dkim)) if found_dkim else
        "no common selector found (DKIM may still exist under a custom name)", good if found_dkim else warn)

    sts = next((t for t in (lookup_txt("_mta-sts." + d) or []) if "v=stsv1" in t.lower()), None)
    row("MTA-STS", sts or "not configured", good if sts else dim)


DNSBLS = (("Spamhaus ZEN", "zen.spamhaus.org"), ("SpamCop", "bl.spamcop.net"),
          ("Barracuda", "b.barracudacentral.org"), ("UCEPROTECT L1", "dnsbl-1.uceprotect.net"),
          ("PSBL", "psbl.surriel.com"), ("DroneBL", "dnsbl.dronebl.org"))


def _dnsbl(ip: str, zone: str) -> str:
    name = ".".join(reversed(ip.split("."))) + "." + zone
    try:
        a = run_with_timeout(socket.gethostbyname, 3.0, name)
    except TimeoutError:
        return "timeout"
    except socket.gaierror as e:
        return "clean" if e.errno == socket.EAI_NONAME else "error"
    return "refused" if a.startswith("127.255.255.") else f"listed ({a})"


def cmd_blocklist(target: str) -> None:
    host = clean_target(target)
    try:
        ip = host if is_ip(host) else resolve(host)
        a = ipaddress.ip_address(ip)
    except (socket.gaierror, ValueError) as e:
        say(f"Error: could not resolve '{host}': {e}")
        return
    if a.version != 4:
        say("Blocklist check currently supports IPv4 only.")
        return
    if not a.is_global:
        say("That is a private/reserved address; blocklists only cover public IPs.")
        return
    section(f"Blocklist check for {ip}")
    say(dim("  querying DNSBLs…"))
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=len(DNSBLS))
    futures = {ex.submit(_dnsbl, ip, zone): name for name, zone in DNSBLS}
    results = {}
    try:
        for fut in concurrent.futures.as_completed(futures, timeout=8):
            name = futures[fut]
            try:
                results[name] = fut.result()
            except Exception:
                results[name] = "error"
    except TimeoutError:
        pass
    ex.shutdown(wait=False, cancel_futures=True)
    listed = 0
    for name, _zone in DNSBLS:
        r = results.get(name, "timeout")
        if r.startswith("listed"):
            listed += 1
            row(name, r, bad)
        elif r == "clean":
            row(name, r, good)
        else:
            row(name, f"{r} (this resolver can't query this list)", warn)
    row("Result", f"listed on {listed} of {len(DNSBLS)} lists", bad if listed else good)
    row("Note", "being listed doesn't prove malicious activity; results depend on your DNS resolver")
