"""Target parsing, DNS/HTTP helpers with hard timeouts (no freeze on stuck DNS)."""
from __future__ import annotations

import http.client
import ipaddress
import os
import re
import socket
import ssl
import threading
import urllib.parse
import urllib.request

from .config import DEFAULT_TOR_SOCKS, TOR_SOCKS_FALLBACKS, UA

_SOCKS_REP = {
    1: "general SOCKS server failure",
    2: "connection not allowed",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


def run_with_timeout(fn, timeout: float, *args, **kwargs):
    """Run callable with a hard timeout using a daemon thread (never blocks forever)."""
    box = {}

    def worker():
        try:
            box["value"] = fn(*args, **kwargs)
        except BaseException as e:
            box["error"] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError(f"timed out after {timeout}s")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def clean_target(target: str) -> str:
    return parse_target(target)[0]


def parse_target(target: str):
    t = (target or "").strip()
    if not t:
        return "", "/", ""
    # Bare IP literals must be handled before URL parsing — IPv6 colons look like ports.
    # Accepts: 8.8.8.8, 2001:db8::1, [2001:db8::1]
    if "://" not in t:
        bare = t[1:-1] if t.startswith("[") and t.endswith("]") else t
        ip_part = bare.split("%", 1)[0]
        if is_ip(ip_part):
            return ip_part, "/", ""
        t = "//" + t
    u = urllib.parse.urlsplit(t)
    host = u.hostname or target.strip()
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    return host, path, (u.scheme or "")


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_onion(host: str) -> bool:
    return (host or "").lower().rstrip(".").endswith(".onion")


def parse_socks(addr: str | None = None) -> tuple[str, int]:
    """Parse host:port or socks5(h)://host:port. Env: IPCHECK_SOCKS, TOR_SOCKS."""
    raw = (addr or os.environ.get("IPCHECK_SOCKS") or os.environ.get("TOR_SOCKS") or DEFAULT_TOR_SOCKS).strip()
    raw = re.sub(r"^socks5h?://", "", raw, flags=re.I)
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0]
    if raw.startswith("["):
        end = raw.find("]")
        host, port_s = raw[1:end], raw[end + 1 :].lstrip(":") or "9050"
    elif raw.count(":") == 1:
        host, port_s = raw.split(":")
    else:
        host, port_s = raw, "9050"
    return host, int(port_s or 9050)


def resolve_tor_socks(addr: str | None = None, timeout: float = 4.0) -> tuple[str, int]:
    """Return a reachable SOCKS proxy.

    Explicit ``--socks`` / ``IPCHECK_SOCKS`` / ``TOR_SOCKS`` is tried alone.
    Otherwise try Tor daemon (9050) then Tor Browser (9150).
    """
    explicit = (addr or os.environ.get("IPCHECK_SOCKS") or os.environ.get("TOR_SOCKS") or "").strip()
    candidates = [parse_socks(explicit)] if explicit else [parse_socks(c) for c in TOR_SOCKS_FALLBACKS]
    errors: list[str] = []
    for socks in candidates:
        try:
            probe_socks(socks, timeout=timeout)
            return socks
        except (OSError, TimeoutError) as e:
            errors.append(f"{socks[0]}:{socks[1]} ({e})")
    tried = "; ".join(errors) if errors else "none"
    raise OSError(
        f"no Tor SOCKS proxy reachable — tried {tried}. "
        "Start Tor (9050) or Tor Browser (9150), or pass --socks HOST:PORT."
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("SOCKS5 connection closed")
        buf.extend(chunk)
    return bytes(buf)


def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float = 15.0,
) -> socket.socket:
    """SOCKS5 CONNECT with remote DNS (required for .onion)."""
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        resp = _recv_exact(s, 2)
        if resp[0] != 5 or resp[1] != 0:
            raise OSError(f"SOCKS5 handshake failed (got {resp.hex()})")
        host_b = dest_host.encode("idna")
        if len(host_b) > 255:
            raise OSError("hostname too long for SOCKS5")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + dest_port.to_bytes(2, "big"))
        hdr = _recv_exact(s, 4)
        if hdr[0] != 5:
            raise OSError("bad SOCKS5 response version")
        if hdr[1] != 0:
            reason = _SOCKS_REP.get(hdr[1], "unknown error")
            raise OSError(
                f"SOCKS5 connect failed ({reason}, rep={hdr[1]}) — is Tor running / onion up?"
            )
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(s, 6)
        elif atyp == 3:
            ln = _recv_exact(s, 1)[0]
            _recv_exact(s, ln + 2)
        elif atyp == 4:
            _recv_exact(s, 18)
        else:
            raise OSError(f"bad SOCKS5 address type {atyp}")
        return s
    except Exception:
        s.close()
        raise


def probe_socks(socks: tuple[str, int], timeout: float = 4.0) -> None:
    """Ensure the SOCKS proxy accepts connections (does not need an onion target)."""
    def _do():
        with socket.create_connection(socks, timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")
            resp = _recv_exact(s, 2)
            if resp[0] != 5:
                raise OSError("not a SOCKS5 proxy")
    run_with_timeout(_do, timeout + 1.0)


def _ssl_wrap(sock: socket.socket, host: str, insecure: bool = False) -> ssl.SSLSocket:
    if insecure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()
    return ctx.wrap_socket(sock, server_hostname=host)


def connect_tcp(host: str, port: int, timeout: float = 6.0, socks: tuple[str, int] | None = None):
    if socks:
        return socks5_connect(socks[0], socks[1], host, port, timeout=timeout)
    return socket.create_connection((host, port), timeout=timeout)


def resolve_all(host: str, timeout: float = 4.0):
    def _lookup():
        v4, v6 = [], []
        for fam, _t, _p, _c, sa in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            ip = sa[0]
            if fam == socket.AF_INET and ip not in v4:
                v4.append(ip)
            elif fam == socket.AF_INET6 and ip not in v6:
                v6.append(ip)
        return v4, v6

    try:
        return run_with_timeout(_lookup, timeout)
    except TimeoutError as e:
        raise socket.gaierror(socket.EAI_AGAIN, f"DNS timed out after {timeout:.0f}s") from e


def resolve(target: str) -> str:
    """Resolve to one address; prefer IPv4, fall back to IPv6."""
    host = clean_target(target)
    if is_ip(host):
        return host
    try:
        v4, v6 = resolve_all(host, timeout=4.0)
    except socket.gaierror:
        raise
    if v4:
        return v4[0]
    if v6:
        return v6[0]
    raise socket.gaierror(socket.EAI_NONAME, f"no addresses for '{host}'")


def reverse_dns(ip: str, timeout: float = 2.0) -> str:
    try:
        return run_with_timeout(socket.gethostbyaddr, timeout, ip)[0]
    except Exception:
        return "-"


def http_get(url, timeout=6.0, data=None, headers=None, max_bytes=None) -> bytes:
    """HTTP GET with socket timeout; also capped by run_with_timeout as a backstop."""
    def _do():
        req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read() if max_bytes is None else r.read(max_bytes)

    # backstop: urllib timeout can still hang on some macOS DNS/proxy paths
    return run_with_timeout(_do, timeout + 2.0)


def fetch_http(url, timeout=6.0, max_redirects=6, read_limit=204800, socks: tuple[str, int] | None = None) -> dict:
    def _do():
        chain, result, cur = [], None, url
        for _ in range(max_redirects + 1):
            u = urllib.parse.urlsplit(cur)
            host = u.hostname
            if not host:
                raise OSError(f"invalid URL: {cur}")
            default_port = 443 if u.scheme == "https" else 80
            port = u.port or default_port
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
            headers = {"User-Agent": UA, "Accept-Encoding": "identity", "Accept": "*/*", "Host": host}

            if socks:
                raw = socks5_connect(socks[0], socks[1], host, port, timeout=timeout)
                sock = raw
                if u.scheme == "https":
                    try:
                        sock = _ssl_wrap(raw, host, insecure=False)
                    except ssl.SSLError:
                        raw.close()
                        raw = socks5_connect(socks[0], socks[1], host, port, timeout=timeout)
                        sock = _ssl_wrap(raw, host, insecure=True)
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
                conn.sock = sock
            else:
                cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
                conn = cls(host, port, timeout=timeout)

            try:
                conn.request("GET", path, headers=headers)
                r = conn.getresponse()
                hdrs, cookies = {}, []
                for k, v in r.getheaders():
                    if k.lower() == "set-cookie":
                        cookies.append(v)
                    else:
                        hdrs[k.lower()] = v
                body = r.read(read_limit)
                chain.append((r.status, cur))
                result = {"status": r.status, "reason": r.reason, "headers": hdrs, "cookies": cookies,
                          "body": body, "url": cur, "chain": chain}
            finally:
                conn.close()
            loc = result["headers"].get("location")
            if result["status"] in (301, 302, 303, 307, 308) and loc and len(chain) <= max_redirects:
                cur = urllib.parse.urljoin(cur, loc)
                continue
            break
        return result

    return run_with_timeout(_do, timeout * (max_redirects + 1) + 2.0)
